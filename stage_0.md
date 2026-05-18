## Role & Goal
You are an expert Go developer and security architect. Build the initial scaffold of an **MCP (Model Context Protocol) server** for Terraform, with **security as the first citizen**. The server must compete with HashiCorp’s official MCP server by directly addressing its known weaknesses: no OAuth, poor input validation, secret sprawl, no policy enforcement, and weak auditing.

## Core Requirements
- Language: **Go 1.23+** (use `go.mod`)
- Protocol: **MCP over stdio + optional HTTPS (with mTLS)**
- Terraform integration: use the official `terraform` CLI (exec) or the `go-tfe` client for Terraform Cloud/Enterprise. Prefer local `terraform` exec for flexibility.
- Security must be baked in from day one – no “secure by config”, only “secure by default”.

## Mandatory Security Features (Non‑negotiable)
1. **OAuth 2.1 with PKCE** – required for every remote connection. Local `stdio` mode may skip only when explicitly disabled with a flag (`--insecure-local` – shows a loud warning).
2. **Per‑request token validation** – verify signature, expiry, audience, and issuer for every incoming request, not just at connection setup.
3. **Strict input validation** – all tool parameters must be validated against an allowlist (regex or type‑safe schemas). Reject any unexpected fields.
4. **Parameterized tool calls** – use typed arguments to prevent command injection (no string concatenation for Terraform commands).
5. **Ephemeral secrets** – leverage Terraform 1.10+ ephemeral values; never write secrets to disk, state, or logs. Integrate with HashiCorp Vault or env vars at runtime.
6. **Built‑in policy enforcement** – embed Open Policy Agent (OPA) to evaluate every Terraform plan against configurable policies (e.g., no public S3 buckets). Fail the apply if policy is violated.
7. **Immutable audit logging** – log every MCP request/response (user, action, timestamp, resource, outcome) to a write‑only, append‑only file or syslog. Logs must be verifiable and tamper‑evident.
8. **Mutual TLS (mTLS)** – required for all remote HTTPS endpoints. Server and client certificates must be validated.
9. **Tool‑level RBAC** – map OAuth scopes or roles to individual tools (read, plan, apply, destroy). Implement a middleware that checks permissions before tool execution.
10. **Secure defaults** – `TLS` on, `--allow-http` disabled, `--insecure-skip-verify` absent. Any insecure flag must be clearly warned and require explicit opt‑in.

## Clear TODO List (Phased Implementation)
The code generator should produce a well‑structured project with placeholders/foundation for each TODO. Use `// TODO(security-first)` comments for unfinished parts.

### Phase 1 – Foundation (Weeks 1–4)
- [ ] Project layout (cmd/, internal/, pkg/, configs/, test/)
- [ ] OAuth 2.1 server & client middleware (package `auth`)
- [ ] Per‑request token validator (JWT with OAuth introspect endpoint)
- [ ] Basic MCP server skeleton (stdio and HTTPS handlers)
- [ ] Immutable audit logger (package `audit`, jsonl format, file with checksums)
- [ ] Secure configuration loader (viper with env override, no hardcoded secrets)
- [ ] Graceful shutdown and signal handling
- [ ] Unit tests for auth, audit, config

### Phase 2 – Core Terraform Operations (Weeks 5–8)
- [ ] Tool: `terraform_plan` – executes `terraform plan -json`, parses output, validates inputs (workspace, var files via allowlist)
- [ ] Tool: `terraform_apply` – only allowed after successful plan AND policy pass
- [ ] Tool: `terraform_show` – reads state, but filters secrets using ephemeral references
- [ ] Tool: `terraform_destroy` – requires explicit confirmation via another tool call (two‑step)
- [ ] Stricter input schemas for all tools (using `jsonschema` or `go‑struct` tags)
- [ ] Parameterized command builder (package `tfexec`) – no shell injection
- [ ] Integration with OPA (package `policy`) – evaluate plan output before apply
- [ ] Basic ephemeral secret injection (read from Vault or env, pass via `-var`)

### Phase 3 – Advanced Controls (Weeks 9–12)
- [ ] mTLS support (generate self‑signed CA for tests, accept certs from config)
- [ ] Ephemeral values full integration – hook into Terraform’s ephemeral resource protocol
- [ ] Tool‑level RBAC middleware – check OAuth scopes against a `tools_permissions.yaml`
- [ ] Real‑time threat detection stub – emit audit events to a metrics sink (Prometheus)
- [ ] Secure remote deployment (Dockerfile, k8s manifests with mTLS and sidecar)
- [ ] Rate limiting per OAuth client (token bucket)
- [ ] Automated dependency scanning (generate SBOM, check known vulnerabilities)

### Phase 4 – Enterprise & Polish (Weeks 13–16)
- [ ] Performance optimization – concurrency limits, plan caching (with TTL and invalidation)
- [ ] Full OpenAPI / MCP schema documentation
- [ ] Helm chart for production deployment
- [ ] Integration tests with a real Terraform workspace (ephemeral)
- [ ] Security posture guide (threat model, incident response)
- [ ] Benchmark suite (plans per second, memory usage)

## Non‑functional Requirements
- **Testing**: unit tests for all security components (auth, audit, policy). Integration tests using `testcontainers` (Terraform, OPA, Vault).
- **Logging**: structured JSON logs (zerolog or slog) with trace ID propagated from MCP headers.
- **Metrics**: Prometheus endpoint for request count, error rate, policy violations.
- **Documentation**: In‑code `README.md` that explains the security model and how to run in production.

## Output Expectations
Generate a **complete, runnable Go project** with:
- `main.go` (entry point)
- `go.mod` and `go.sum`
- All packages listed above (stubs with interfaces and TODOs)
- A sample `config.yaml` showing OAuth issuer, mTLS paths, OPA policies path
- A `Makefile` with targets: `build`, `test`, `lint`, `run-local`
- A `docker-compose.yml` for local development (OAuth mock, Vault mock, OPA)

The code must compile (no missing imports). Prefer the standard library + well‑known secure packages (`oauth2`, `jwt`, `opa/rego`, `go‑tfe`, `viper`, `slog`). Do not generate the full implementation of every tool – but provide clear function signatures and TODOs that a developer can fill in. The most important parts: **auth middleware, audit logger, and parameterized Terraform exec** must be fully implemented, not just stubs.

## Style & Quality
- Follow Go best practices (error wrapping, context propagation, no global state)
- Use `context.Context` for all request‑scoped values (user ID, trace ID, deadline)
- Add `//go:embed` for embedded policy templates
- Write security‑aware comments explaining why each decision is made (e.g., “using bcrypt because …”)

Begin!