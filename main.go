package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/mux"
	"github.com/miekg/dns"
	"github.com/redis/go-redis/v9"
)

type BalancingStrategy string

const (
	RoundRobin           BalancingStrategy = "roundrobin"
	ConsistentHashIP     BalancingStrategy = "consistent_hash_ip"
	ConsistentHashIPPort BalancingStrategy = "consistent_hash_ip_port"
	AllActive            BalancingStrategy = "all_active"
)

type Server struct {
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Active bool   `json:"active"`
}

type DNSRecord struct {
	Domain   string            `json:"domain"`
	Type     string            `json:"type"` // A или AAAA
	Servers  []Server          `json:"servers"`
	Strategy BalancingStrategy `json:"strategy"`
	Updated  time.Time         `json:"updated"`
}

type HealthStatus struct {
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Active bool   `json:"active"`
}

type RedisClient struct {
	client *redis.ClusterClient
	ctx    context.Context
}

func NewRedisClient(addrs []string) *RedisClient {
	rdb := redis.NewClusterClient(&redis.ClusterOptions{
		Addrs:        addrs,
		Password:     os.Getenv("REDIS_PASSWORD"),
		DialTimeout:  5 * time.Second,
		ReadTimeout:  3 * time.Second,
		WriteTimeout: 3 * time.Second,
	})

	ctx := context.Background()
	if err := rdb.Ping(ctx).Err(); err != nil {
		log.Fatalf("Failed to connect to Redis: %v", err)
	}

	return &RedisClient{
		client: rdb,
		ctx:    ctx,
	}
}

func (r *RedisClient) GetRecord(domain, recordType string) (*DNSRecord, error) {
	key := fmt.Sprintf("dns:%s:%s", domain, recordType)
	data, err := r.client.Get(r.ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("record not found")
	}
	if err != nil {
		return nil, err
	}

	var record DNSRecord
	if err := json.Unmarshal([]byte(data), &record); err != nil {
		return nil, err
	}
	return &record, nil
}

func (r *RedisClient) SetRecord(record *DNSRecord) error {
	key := fmt.Sprintf("dns:%s:%s", record.Domain, record.Type)
	record.Updated = time.Now()
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return r.client.Set(r.ctx, key, data, 0).Err()
}

func (r *RedisClient) DeleteRecord(domain, recordType string) error {
	key := fmt.Sprintf("dns:%s:%s", domain, recordType)
	return r.client.Del(r.ctx, key).Err()
}

func (r *RedisClient) UpdateServerStatus(domain, recordType, host string, port int, active bool) error {
	record, err := r.GetRecord(domain, recordType)
	if err != nil {
		return err
	}

	for i := range record.Servers {
		if record.Servers[i].Host == host && record.Servers[i].Port == port {
			record.Servers[i].Active = active
			return r.SetRecord(record)
		}
	}
	return fmt.Errorf("server not found")
}

type LoadBalancer struct {
	roundRobinCounters sync.Map
}

func NewLoadBalancer() *LoadBalancer {
	return &LoadBalancer{}
}

func (lb *LoadBalancer) SelectServers(record *DNSRecord, clientIP string, clientPort int) []Server {
	var activeServers []Server
	for _, s := range record.Servers {
		if s.Active {
			activeServers = append(activeServers, s)
		}
	}

	if len(activeServers) == 0 {
		return nil
	}

	switch record.Strategy {
	case RoundRobin:
		return []Server{lb.roundRobin(record.Domain, activeServers)}
	case ConsistentHashIP:
		return []Server{lb.consistentHash(clientIP, activeServers)}
	case ConsistentHashIPPort:
		key := fmt.Sprintf("%s:%d", clientIP, clientPort)
		return []Server{lb.consistentHash(key, activeServers)}
	case AllActive:
		return activeServers
	default:
		return []Server{activeServers[0]}
	}
}

func (lb *LoadBalancer) roundRobin(key string, servers []Server) Server {
	val, _ := lb.roundRobinCounters.LoadOrStore(key, 0)
	counter := val.(int)
	server := servers[counter%len(servers)]
	lb.roundRobinCounters.Store(key, counter+1)
	return server
}

func (lb *LoadBalancer) consistentHash(key string, servers []Server) Server {
	h := fnv.New32a()
	h.Write([]byte(key))
	hash := h.Sum32()
	idx := int(hash) % len(servers)
	return servers[idx]
}

type DNSServer struct {
	redis    *RedisClient
	balancer *LoadBalancer
}

func NewDNSServer(redis *RedisClient) *DNSServer {
	return &DNSServer{
		redis:    redis,
		balancer: NewLoadBalancer(),
	}
}

func (ds *DNSServer) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	msg := new(dns.Msg)
	msg.SetReply(r)
	msg.Authoritative = true

	for _, q := range r.Question {
		domain := strings.TrimSuffix(q.Name, ".")
		var recordType string

		switch q.Qtype {
		case dns.TypeA:
			recordType = "A"
		case dns.TypeAAAA:
			recordType = "AAAA"
		default:
			continue
		}

		record, err := ds.redis.GetRecord(domain, recordType)
		if err != nil {
			log.Printf("Failed to get record for %s: %v", domain, err)
			continue
		}

		clientIP, _, _ := net.SplitHostPort(w.RemoteAddr().String())
		servers := ds.balancer.SelectServers(record, clientIP, 0)

		for _, srv := range servers {
			if q.Qtype == dns.TypeA {
				rr := &dns.A{
					Hdr: dns.RR_Header{
						Name:   q.Name,
						Rrtype: dns.TypeA,
						Class:  dns.ClassINET,
						Ttl:    300,
					},
					A: net.ParseIP(srv.Host),
				}
				msg.Answer = append(msg.Answer, rr)
			} else if q.Qtype == dns.TypeAAAA {
				rr := &dns.AAAA{
					Hdr: dns.RR_Header{
						Name:   q.Name,
						Rrtype: dns.TypeAAAA,
						Class:  dns.ClassINET,
						Ttl:    300,
					},
					AAAA: net.ParseIP(srv.Host),
				}
				msg.Answer = append(msg.Answer, rr)
			}
		}
	}

	w.WriteMsg(msg)
}

func (ds *DNSServer) Start(addr string) error {
	dns.HandleFunc(".", ds.ServeDNS)
	server := &dns.Server{Addr: addr, Net: "udp"}
	log.Printf("Starting DNS server on %s", addr)
	return server.ListenAndServe()
}

type APIServer struct {
	redis  *RedisClient
	router *mux.Router
}

func NewAPIServer(redis *RedisClient) *APIServer {
	api := &APIServer{
		redis:  redis,
		router: mux.NewRouter(),
	}
	api.setupRoutes()
	return api
}

func (api *APIServer) setupRoutes() {
	api.router.HandleFunc("/api/v1/records", api.CreateRecord).Methods("POST")
	api.router.HandleFunc("/api/v1/records/{domain}/{type}", api.GetRecord).Methods("GET")
	api.router.HandleFunc("/api/v1/records/{domain}/{type}", api.UpdateRecord).Methods("PUT")
	api.router.HandleFunc("/api/v1/records/{domain}/{type}", api.DeleteRecord).Methods("DELETE")
	api.router.HandleFunc("/api/v1/health", api.UpdateHealth).Methods("POST")
}

func (api *APIServer) CreateRecord(w http.ResponseWriter, r *http.Request) {
	var record DNSRecord
	if err := json.NewDecoder(r.Body).Decode(&record); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if err := api.redis.SetRecord(&record); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(record)
}

func (api *APIServer) GetRecord(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	domain := vars["domain"]
	recordType := vars["type"]

	record, err := api.redis.GetRecord(domain, recordType)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}

	json.NewEncoder(w).Encode(record)
}

func (api *APIServer) UpdateRecord(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	domain := vars["domain"]
	recordType := vars["type"]

	var record DNSRecord
	if err := json.NewDecoder(r.Body).Decode(&record); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	record.Domain = domain
	record.Type = recordType

	if err := api.redis.SetRecord(&record); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	json.NewEncoder(w).Encode(record)
}

func (api *APIServer) DeleteRecord(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	domain := vars["domain"]
	recordType := vars["type"]

	if err := api.redis.DeleteRecord(domain, recordType); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (api *APIServer) UpdateHealth(w http.ResponseWriter, r *http.Request) {
	var status HealthStatus
	if err := json.NewDecoder(r.Body).Decode(&status); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{"status": "updated"})
}

func (api *APIServer) StartTLS(addr, certFile, keyFile, caFile string) error {
	caCert, err := os.ReadFile(caFile)
	if err != nil {
		return fmt.Errorf("failed to read CA cert: %v", err)
	}

	caCertPool := x509.NewCertPool()
	caCertPool.AppendCertsFromPEM(caCert)

	tlsConfig := &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  caCertPool,
		MinVersion: tls.VersionTLS12,
	}

	server := &http.Server{
		Addr:      addr,
		Handler:   api.authMiddleware(api.router),
		TLSConfig: tlsConfig,
	}

	log.Printf("Starting API server with mTLS on %s", addr)
	return server.ListenAndServeTLS(certFile, keyFile)
}

func (api *APIServer) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "No client certificate", http.StatusUnauthorized)
			return
		}

		cert := r.TLS.PeerCertificates[0]
		allowedDNsStr := os.Getenv("ALLOWED_DNS")
		if allowedDNsStr == "" {
			log.Println("Warning: ALLOWED_DNS not set, allowing all certificates")
			next.ServeHTTP(w, r)
			return
		}

		allowedDNs := strings.Split(allowedDNsStr, ";")

		subject := cert.Subject
		clientDN := fmt.Sprintf("C=%s, O=%s, CN=%s",
			strings.Join(subject.Country, ","),
			strings.Join(subject.Organization, ","),
			subject.CommonName,
		)

		allowed := false
		for _, dn := range allowedDNs {
			normalizedAllowed := strings.TrimSpace(dn)
			normalizedClient := strings.TrimSpace(clientDN)

			if normalizedAllowed == normalizedClient {
				allowed = true
				break
			}
		}

		if !allowed {
			log.Printf("Unauthorized access attempt from DN: %s", clientDN)
			http.Error(w, "Unauthorized", http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func main() {
	redisAddrs := strings.Split(os.Getenv("REDIS_ADDRS"), ",")
	if len(redisAddrs) == 0 {
		log.Fatal("REDIS_ADDRS not set")
	}

	redisClient := NewRedisClient(redisAddrs)

	dnsServer := NewDNSServer(redisClient)
	go func() {
		if err := dnsServer.Start(":53"); err != nil {
			log.Fatalf("DNS server failed: %v", err)
		}
	}()

	apiServer := NewAPIServer(redisClient)
	certFile := os.Getenv("TLS_CERT_FILE")
	keyFile := os.Getenv("TLS_KEY_FILE")
	caFile := os.Getenv("TLS_CA_FILE")

	if err := apiServer.StartTLS(":8443", certFile, keyFile, caFile); err != nil {
		log.Fatalf("API server failed: %v", err)
	}
}
