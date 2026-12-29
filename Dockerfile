# syntax=docker/dockerfile:1

FROM golang:1.25-alpine AS builder
WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -o /cryptkeeper ./cmd/cryptkeeper

FROM alpine:3.21
RUN apk --no-cache add ca-certificates
WORKDIR /app

COPY --from=builder /cryptkeeper /app/cryptkeeper
COPY config.yaml /app/config.yaml

EXPOSE 8000 5696 50051

CMD ["/app/cryptkeeper"]
