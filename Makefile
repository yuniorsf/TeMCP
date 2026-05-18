BINARY   := temcp
MODULE   := github.com/yuniorsf/temcp
CMD_PATH := ./cmd/mcp-server

.PHONY: all build test lint run-local clean vet tidy audit-verify certs

all: build

## build: compile the server binary
build:
	go build -trimpath -ldflags "-s -w" -o bin/$(BINARY) $(CMD_PATH)

## test: run all tests with race detector
test:
	go test -race -timeout 120s ./...

## lint: run golangci-lint
lint:
	golangci-lint run ./...

## vet: run go vet
vet:
	go vet ./...

## tidy: tidy go.mod / go.sum
tidy:
	go mod tidy

## run-local: start in insecure stdio mode (development only)
run-local: build
	@echo "⚠  Running in insecure local mode – auth disabled"
	./bin/$(BINARY) --config configs/config.yaml --insecure-local

## audit-verify: verify the integrity of the audit log hash chain
audit-verify: build
	./bin/$(BINARY) verify-audit --log /var/log/temcp/audit.jsonl --checksum /var/log/temcp/audit.sha256

## certs: generate self-signed mTLS certs for local testing (requires openssl)
certs:
	@mkdir -p certs
	# CA
	openssl req -new -x509 -days 3650 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
	  -keyout certs/ca.key -out certs/ca.crt \
	  -subj "/CN=TeMCP Local CA"
	# Server cert
	openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
	  -keyout certs/server.key -out certs/server.csr \
	  -subj "/CN=localhost"
	openssl x509 -req -days 365 -in certs/server.csr \
	  -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial \
	  -out certs/server.crt
	# Client cert (for mTLS)
	openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
	  -keyout certs/client.key -out certs/client.csr \
	  -subj "/CN=temcp-client"
	openssl x509 -req -days 365 -in certs/client.csr \
	  -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial \
	  -out certs/client.crt
	@echo "Certs written to ./certs/"

## clean: remove build artifacts
clean:
	rm -rf bin/ certs/*.crt certs/*.key certs/*.csr certs/*.srl
