# Plumb Local OTel Prep & Backend Guides

This directory holds non-destructive OpenTelemetry setup guides, language instrumentation helpers, and multi-APM collector configurations for exporting spans and logs to Plumb on loopback (`127.0.0.1`).

---

## 1. Shared Local OTel Collector (`grafana/otel-lgtm`)

Export telemetry to one local `grafana/otel-lgtm` container (see [`ops/otel-lgtm/docker-compose.yml`](../../ops/otel-lgtm/docker-compose.yml) for the loopback-bound Compose setup):

```bash
docker compose -f ops/otel-lgtm/docker-compose.yml up -d
```

If your dev server already binds `:3000`, map Grafana's host port to `:3005`:

```bash
PLUMB_GRAFANA_PORT=3005 docker compose -f ops/otel-lgtm/docker-compose.yml up -d
```

- **OTLP HTTP Ingestion:** `http://127.0.0.1:4318` (`/v1/traces`, `/v1/logs`)
- **OTLP gRPC Ingestion:** `127.0.0.1:4317`
- **Grafana UI:** `http://127.0.0.1:3000` (or `http://127.0.0.1:3005`)
- **Loki API:** `http://127.0.0.1:3100`
- **Tempo API:** `http://127.0.0.1:3200`

### Zero-PII & Mapping Guardrails

- Emit `service.name` consistently across spans and logs, plus `commit.sha` (or `vcs.commit.sha`) matching the inspected commit.
- Record route templates (`req.route.path`) rather than raw URLs or query strings.
- Never record raw request bodies, user emails, transcripts, credentials, or auth tokens inside span attributes or logs.

---

## 2. Language & Backend Guides

1. **Go Services (`net/http`, Gin, Chi, gRPC, `database/sql`, `slog`):**
   - Guide: [`docs/otel-prep/go.md`](./go.md)
   - Bootstrap template: [`docs/otel-prep/patches/go/otel.go`](./patches/go/otel.go)
2. **Multi-APM Backends & Loopback OTel Collector (Tempo/Loki, Jaeger v2, OTLP File, Datadog, Honeycomb, New Relic, SigNoz, Elastic, AWS ADOT):**
   - Guide: [`docs/otel-prep/apm-backends.md`](./apm-backends.md)
   - Collector configs: [`ops/otel-collector/`](../../ops/otel-collector/) and [`ops/jaeger/`](../../ops/jaeger/)
