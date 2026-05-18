# ---- Build stage ----
FROM golang:1.25-alpine AS builder

RUN apk add --no-cache git ca-certificates

WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags "-s -w" \
    -o /temcp ./cmd/mcp-server

# ---- Runtime stage ----
# Distroless: no shell, no package manager, minimal attack surface.
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /temcp /temcp
COPY --from=builder /build/configs /configs
COPY --from=builder /build/policies /policies

# Expose HTTPS port only (no plain HTTP).
EXPOSE 8443

# Metrics port (internal; not exposed externally by default).
EXPOSE 9090

ENTRYPOINT ["/temcp", "--config", "/configs/config.yaml"]
