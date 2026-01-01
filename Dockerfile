FROM golang:1.21 AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -a -installsuffix cgo -o dns-authority .

FROM alpine:latest

RUN apk --no-cache add ca-certificates zsh

WORKDIR /root/

COPY --from=builder /app/dns-authority .

EXPOSE 5354/udp 8443

CMD ["./dns-authority"]