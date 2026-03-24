# ── Stage 1: Build ────────────────────────────────────────────────
FROM golang:1.22-alpine AS builder

ARG VERSION=dev
ARG BUILD_TIME

WORKDIR /app

# Install build dependencies
RUN apk add --no-cache gcc musl-dev

# Download dependencies first (layer caching)
COPY go.mod go.sum ./
RUN go mod download

# Copy source
COPY . .

# Build static binary
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build \
    -ldflags="-s -w -X main.version=${VERSION} -X main.buildTime=${BUILD_TIME}" \
    -trimpath \
    -o /bin/ztg-gateway \
    ./cmd/server

# ── Stage 2: Distroless ───────────────────────────────────────────
FROM gcr.io/distroless/static-debian12:nonroot AS production

LABEL org.opencontainers.image.title="ZeroTrustGate Gateway"
LABEL org.opencontainers.image.description="Zero-trust API security gateway"
LABEL org.opencontainers.image.source="https://gitlab.com/w11ga/zerotrustgate"

# Copy binary from builder
COPY --from=builder /bin/ztg-gateway /ztg-gateway

# Copy TLS certs and migration files (mounted via volumes in production)
# These are placeholders — real certs are injected at runtime

EXPOSE 8443

ENTRYPOINT ["/ztg-gateway"]
