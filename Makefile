.PHONY: dev infra stop test certs migrate lint help

GATEWAY_DIR := apps/gateway
WEB_DIR     := apps/web

## help: Print this help message
help:
	@echo "ZeroTrustGate — Developer Commands"
	@echo ""
	@echo "  make infra         Start all infrastructure (PostgreSQL, Redis, Qdrant, NATS, Grafana)"
	@echo "  make infra-stop    Stop and remove infrastructure containers"
	@echo "  make migrate       Apply database migrations"
	@echo "  make certs         Generate development TLS certificates + CA"
	@echo "  make dev-gateway   Start Go gateway in dev mode (hot-reload via air)"
	@echo "  make dev-web       Start Next.js web app in dev mode"
	@echo "  make test          Run all tests (gateway + web)"
	@echo "  make test-gateway  Run gateway Go tests with race detector"
	@echo "  make test-web      Run web Vitest tests"
	@echo "  make lint          Lint Go + TypeScript code"
	@echo "  make build         Build production Docker images"
	@echo ""

## infra: Start all infrastructure containers
infra:
	docker-compose up -d postgres redis qdrant nats prometheus grafana
	@echo "Waiting for PostgreSQL to be ready..."
	@until docker exec ztg-postgres pg_isready -U ztg > /dev/null 2>&1; do sleep 1; done
	@echo "✓ All infrastructure running"
	@echo "  PostgreSQL : localhost:5433"
	@echo "  Redis      : localhost:6380"
	@echo "  Qdrant     : localhost:6335"
	@echo "  NATS       : localhost:4223"
	@echo "  Prometheus : http://localhost:9091"
	@echo "  Grafana    : http://localhost:3101 (admin / ztg_dev)"

## infra-stop: Stop infrastructure containers
infra-stop:
	docker-compose down

## migrate: Apply database schema migrations
migrate:
	@echo "Applying migrations..."
	psql $$DATABASE_URL < $(GATEWAY_DIR)/migrations/001_init.sql
	@echo "✓ Migrations applied"

## certs: Generate self-signed CA + server + JWT certificates for development
certs:
	@mkdir -p certs
	@echo "Generating CA..."
	openssl ecparam -genkey -name P-384 -out certs/ca.key
	openssl req -new -x509 -key certs/ca.key -out certs/ca.crt -days 3650 \
		-subj "/CN=ZeroTrustGate-Dev-CA/O=ZeroTrustGate/C=US"
	@echo "Generating server certificate..."
	openssl ecparam -genkey -name P-384 -out certs/server.key
	openssl req -new -key certs/server.key -out certs/server.csr \
		-subj "/CN=localhost/O=ZeroTrustGate/C=US"
	openssl x509 -req -in certs/server.csr -CA certs/ca.crt -CAkey certs/ca.key \
		-CAcreateserial -out certs/server.crt -days 365 \
		-extfile <(echo "subjectAltName=DNS:localhost,IP:127.0.0.1")
	@echo "Generating JWT RSA-4096 key pair..."
	openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out certs/jwt.key
	openssl rsa -pubout -in certs/jwt.key -out certs/jwt.pub
	@echo "✓ Development certificates generated in ./certs/"

## dev-gateway: Run Go gateway with live reload (requires air: go install github.com/air-verse/air@latest)
dev-gateway:
	cd $(GATEWAY_DIR) && air

## dev-web: Run Next.js development server
dev-web:
	cd $(WEB_DIR) && npm run dev

## test: Run all tests
test: test-gateway test-web

## test-gateway: Run Go tests with race detector and coverage
test-gateway:
	cd $(GATEWAY_DIR) && go test -race -coverprofile=coverage.out -covermode=atomic ./...
	cd $(GATEWAY_DIR) && go tool cover -func=coverage.out | grep total

## test-web: Run Next.js Vitest tests
test-web:
	cd $(WEB_DIR) && npm run test

## lint: Lint Go and TypeScript
lint:
	cd $(GATEWAY_DIR) && go vet ./...
	cd $(WEB_DIR) && npm run lint

## build: Build all production Docker images
build:
	docker build -t zerotrustgate/gateway:latest -f $(GATEWAY_DIR)/Dockerfile $(GATEWAY_DIR)/
	docker build -t zerotrustgate/web:latest -f $(WEB_DIR)/Dockerfile $(WEB_DIR)/
