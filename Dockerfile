# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder
ENV GOTOOLCHAIN=auto
RUN apk --no-cache add gcc musl-dev
WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=1 go build -o /cryptkeeper ./cmd/cryptkeeper && \
    CGO_ENABLED=0 go build -o /cryptkeeper-agent ./cmd/agent

FROM alpine:3.21
RUN apk --no-cache add ca-certificates openssl bash && \
    adduser -D -u 10001 cryptkeeper
WORKDIR /app

COPY --from=builder /cryptkeeper /app/cryptkeeper
COPY --from=builder /cryptkeeper-agent /app/cryptkeeper-agent
COPY config.yaml /app/config.yaml
COPY scripts/generate_certificates.sh /app/scripts/generate_certificates.sh
RUN chmod +x /app/scripts/generate_certificates.sh && \
    mkdir -p /app/scripts/certs /app/data/wal && \
    chown -R cryptkeeper:cryptkeeper /app

USER cryptkeeper
EXPOSE 8000 5696

# Generate ephemeral dev TLS certs at container startup only if not mounted via Secret
ENTRYPOINT ["/bin/sh", "-c", "if [ ! -f /app/scripts/certs/server.crt ]; then cd /app/scripts && ./generate_certificates.sh && cd /app; fi && exec /app/cryptkeeper"]
