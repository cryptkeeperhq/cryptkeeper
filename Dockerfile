# syntax=docker/dockerfile:1

FROM golang:1.25-alpine AS builder
ENV GOTOOLCHAIN=auto
RUN apk --no-cache add gcc musl-dev
WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=1 go build -o /cryptkeeper ./cmd/cryptkeeper && \
    CGO_ENABLED=0 go build -o /cryptkeeper-agent ./cmd/agent

FROM alpine:3.21
RUN apk --no-cache add ca-certificates openssl bash
WORKDIR /app

COPY --from=builder /cryptkeeper /app/cryptkeeper
COPY --from=builder /cryptkeeper-agent /app/cryptkeeper-agent
COPY config.yaml /app/config.yaml
COPY scripts/generate_certificates.sh /app/scripts/generate_certificates.sh
RUN chmod +x /app/scripts/generate_certificates.sh && \
    cd /app/scripts && ./generate_certificates.sh && cd /app

EXPOSE 8000 5696 50051

CMD ["/app/cryptkeeper"]
