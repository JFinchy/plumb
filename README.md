# Plumb

**Execution intelligence for on-call debugging and PR review — without guessing.**

Plumb links your code's exact commit AST and git history with OpenTelemetry traces and logs so engineers can step through what actually executed, inspect masked data timelines, and see why a failure happened. When telemetry is missing, hidden, or ambiguous, Plumb refuses to extrapolate.

> **Prime Directive:** Prefer `"Can't tell"` over a confident wrong answer.

`Zero-PII Storage` · `Deterministic SHA Maps` · `Read-Only Replay` · `Loopback Only (127.0.0.1)`

---

![Plumb Workbench walkthrough across Trace, Step-Through, Visual Stage, PR Review, and History lenses](./docs/assets/plumb-walkthrough.gif)

*Captured live from `npm run ui` using built-in, zero-PII synthetic sample cases — no Docker stack or target repository required.*

---

## Quickstart (30 seconds)

Requires **Node.js `>=22`** (tested on Node 24).

```bash
npm install
npm run build
npm run ui
```

Open **`http://127.0.0.1:4310`** in your browser. By default, Plumb starts on loopback with two built-in zero-PII sample cases so you can explore every lens immediately.

> **Note:** `npm install` may print a warning if `tree-sitter` native install scripts are skipped; the TypeScript build, Rust/Go WASM/tree-sitter extractors, and test suites pass cleanly.

<details>
<summary><strong>Run the full synthetic Bookshop investigation (CLI + domain pack + OTLP capture)</strong></summary>

This creates a temporary two-route repository and a synthetic two-request OTLP trace (one `GET /api/books` returning `200`, one failing `POST /api/cart` returning `500`), then launches the workbench against it:

```bash
export SHOP=$(mktemp -d)
git -C "$SHOP" init -q
mkdir -p "$SHOP/app/api/books" "$SHOP/app/api/cart"
printf 'export async function GET() {\n  return Response.json({ ok: true });\n}\n' > "$SHOP/app/api/books/route.ts"
printf 'export async function POST() {\n  throw new Error("cart is unavailable");\n}\n' > "$SHOP/app/api/cart/route.ts"
git -C "$SHOP" add -A
git -C "$SHOP" -c user.name=Demo -c user.email=demo@example.com commit -qm shop
node -e '
const [head, file] = process.argv.slice(1);
const attr = (key, value) => ({ key, value: { stringValue: value } });
const span = (trace, n, method, route, status) => ({
  traceId: trace.repeat(16), spanId: "d4".repeat(8), name: method + " " + route,
  startTimeUnixNano: String(n * 1000000000), endTimeUnixNano: String(n * 1000000000 + 1000),
  attributes: [attr("http.method", method), attr("http.route", route),
    attr("http.status_code", status), attr("bookshop.customer_id", "CUS-0001")],
  ...(status === "500" ? { status: { code: 2 }, events: [{ name: "exception", attributes: [
    attr("exception.type", "Error"), attr("exception.message", "cart is unavailable")] }] } : {}),
});
require("fs").writeFileSync(file, JSON.stringify({ resourceSpans: [{
  resource: { attributes: [attr("service.name", "bookshop-web"), attr("commit.sha", head)] },
  scopeSpans: [{ spans: [span("a1", 1, "GET", "/api/books", "200"), span("a2", 2, "POST", "/api/cart", "500")] }],
}] }));
' "$(git -C "$SHOP" rev-parse HEAD)" "$SHOP/capture.json"

npm run ui -- --repo "$SHOP" --app bookshop --otlp "$SHOP/capture.json" \
  --pack adapters/domain/example-bookshop/dist/index.js
```

Open `http://127.0.0.1:4310` and in the **Trace** lens:
1. Search `CUS-0001` to inspect **Subject card**, **Request history**, and **Journeys**.
2. Click **Step through** on `POST /api/cart` and press **Show verdict** → `thrown_error` (`Evidenced`, citing `R7_THROW_ERROR_EVENT`).
3. Note `POST /api/cart` is marked **Not replayable** (write method), while `GET /api/books` is replayable and reports `cant_tell` (no failure recorded does not prove success).
4. In **Journeys**, *"Check out"* reports `not observed` (`Can't tell`).

</details>

---

## Visual Tour

### 1. Trace & Investigate
Jump from a trace ID, customer/order identifier, or incident URL to a hop spine, correlated masked logs, subject request history, and journey coverage.

![Plumb Trace lens](./docs/assets/ui-trace.png)

### 2. Step-Through & Zero-PII Inspector
Step through every AST node at the trace's exact `commit.sha` (`j`/`k` navigation) with explicit certainty badges (**`Evidenced`**, **`Inferred`**, **`Can't tell`**), untaken branch markers, ephemeral session-HMAC data timelines, and a cited verdict drawer.

![Plumb Step-Through lens](./docs/assets/ui-step-through.png)

### 3. Synchronized Visual Stage
Scrub step-by-step across **Architecture**, **UI verification** (Playwright screenshots linked to code steps), and **State machine** views alongside guard **Safety Properties**.

![Plumb Visual Stage lens](./docs/assets/ui-visual-stage.png)

### 4. PR Review & Living History
Compare `base → head` with untouched paths dimmed, CI Ghost-Diff replay checks, **Human Prompt** vs **Autonomous Agent Choice** attribution, and a 3-tier git history swimlane (`Changed path` · `Edited logic` · `Outside path`).

![Plumb PR Review lens](./docs/assets/ui-pr-review.png)

---

## How an Investigation Works

![On-call investigation flow](./docs/assets/on-call-flow.svg)

Every claim in Plumb carries an explicit epistemic state instead of guessing:

- **`Evidenced`** — A twin-tested rule matched recorded spans or logs directly deciding that step or failure.
- **`Inferred`** — Consistent with recorded evidence (e.g., return nodes or time-gap journey grouping), but not proven by an isolated span.
- **`Can't tell`** (`cant_tell`) — Commit SHA does not match loaded code, telemetry is missing/hidden, or evidence conflicts. **Never synthesized or extrapolated.**

Every `Evidenced` rule in [`packages/evidence-engine`](./packages/evidence-engine) ships with **Removal** and **Corruption** twin tests proving that deleting or tampering with the deciding datum downgrades the output to `"Can't tell"`.

<details>
<summary><strong>Full Investigate lens claim matrix (what each action produces & refuses to claim)</strong></summary>

| Feature | What you get | Where | What it refuses to claim |
|---|---|---|---|
| **Identifier lookup** | Resolves a domain-pack identifier to an in-memory opaque subject ref (`exact` auto-resolves; `likely` asks you to pick). | Trace lookup box, MCP `lookup_subject` | Unrecognized input → `Can't tell`. Distinguishes *"cannot search kind"* from *"no match"*. |
| **Subject card** | Declared facts marked `allowed`, `masked`, or `absent` (fetched on demand, never persisted). | **Subject card** button | Undeclared facts are dropped cleanly. |
| **Request history** | Matching requests from imported captures and searchable backends with replay eligibility & node diff. | **Request history** button | Explicitly warns when backend results may be partial. |
| **Journeys** | Product flows overlaid onto requests (`reached`, `failed`, `not observed`) + stale/suggested steps. | **Journeys** button | Time-gap grouping is at most `Inferred`; unseen steps → `Can't tell`. |
| **Read-only replay** | Replays a captured trace through Visual Stage without sending external requests. | **Replay** on row or step | Refused if a write is recorded or read-only safety cannot be verified. |
| **Step-Through** | Code tree at the trace's exact `commit.sha` with step certainties & untaken arms. | **Step through** | Zero steps generated if `commit.sha` matches no loaded code map. |
| **Incident & blast radius** | Masked incident view, nearby deployments, candidate release, failed traces grouped by path. | Incident URL lookup → **Blast radius** | Nearby release is surfaced as a candidate, never claimed as root cause. |
| **Verdict & export** | `dependency_error`, `thrown_error`, `request_rejected`, or `cant_tell` citing exact rules/spans + optional non-persisted human override. | Step-Through **Show verdict**, MCP `verdict` | No root-cause claims and no *"it succeeded"* verdict; ticket exports keep IDs only. |
| **MCP tools** | `lookup_subject`, `incident_triage`, `verdict`, `lookup`, `step_through`, `history_digest`, `compare_traces`, `instrumentation_gaps`, `replay_check`, `pr_review` (all support `detail` / zero-PII). | `npm run mcp` | Arguments are not echoed; no live network `replay_sandbox` tool is exposed over MCP. |
| **Runtime capture** | Local `sandbox_mock` breakpoint entries and masked watches. | Node Inspector CLI → `/runtime.html` | Never claims code did *not* run. |

</details>

---

## Architecture & Trust Boundaries

![Architecture and trust boundaries](./docs/assets/architecture.svg)

Plumb enforces seven core invariants verified continuously by CI scripts:

1. **Deterministic Code Maps** — Building a `CodeMap` twice for the same commit SHA emits byte-identical canonical JSON (pinned TypeScript compiler, UTF-16 sorted keys, zero timestamps).
2. **Twin-Tested Rules** — Every `Evidenced` rule has both Removal and Corruption twin tests.
3. **Zero-PII Default-Deny Masking** — Sensitive attributes are masked as `{ key, state, display }` using ephemeral in-memory session HMAC keys; `revealed: true` / `unmasked: true` replays are rejected server-side.
4. **Read-Only Target Repositories** — Reads external repos strictly via `git archive`, `git log`, `git diff`, `git ls-tree`, and `git rev-parse` — never edits or checks out branches inside them.
5. **Read-Only Replay & `sandbox_mock` Simulation** — No UI route or MCP tool replays live mutations (`runReadOnlyReplay` rejects writes); Feature Flag Fork Bars run only on in-process mock samples (`repo-b-memory-route`), never on imported or real repo cases.
6. **Code-Only AI Explain** — AST explanations read static `CodeMap` and `HistoryLedger` context only (`traceBytesRead: 0`), cached by `(astHash + commitSha)`.
7. **Adapter Isolation** — `packages/core-*` and `packages/evidence-engine` contain zero vendor or framework names (enforced by `npm run lint`).

---

## Connect Your Own Repos & Telemetry

```bash
# 1. Zero-Docker local OTLP HTTP/JSON listener + workbench UI (separate loopback port)
npm run plumb -- ui --repo /path/to/repo --app my-app --otlp-listen 4318
# Point your app at OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318 OTEL_EXPORTER_OTLP_PROTOCOL=http/json

# 2. Offline OTLP JSON/JSONL capture
npm run plumb -- ui --repo /path/to/repo --app my-app --otlp ./capture.json

# 3. Local Grafana Tempo + Loki stack or Jaeger
npm run ui -- --repo /path/to/repo --app my-app --tempo http://127.0.0.1:3200 --loki http://127.0.0.1:3100
npm run ui -- --repo /path/to/repo --app my-app --jaeger http://127.0.0.1:16686

# 4. Pre-flight check, agent MCP config snippet, Golden Step Contracts & .plumb.json bundles
npm run plumb -- doctor --repo /path/to/repo --otlp ./capture.json
npm run plumb -- init --dry-run
npm run plumb -- assert --generate --repo /path/to/repo --otlp ./capture.json --out ./contract.json
npm run plumb -- bundle export --repo /path/to/repo --otlp ./capture.json --out ./proof.plumb.json
npm run plumb -- bundle verify ./proof.plumb.json
# A step contract pins the commit its trace ran. A bundle is unsigned: verify shows it is consistent, not who made it.

# 5. With a Domain Pack, PagerDuty incidents, and GitHub deployments
PLUMB_INCIDENT_TOKEN="..." PLUMB_DEPLOYS_TOKEN="..." npm run ui -- \
  --repo /path/to/repo --app my-app --jaeger http://127.0.0.1:16686 \
  --pack ./my-pack.mjs --incident-host acct.pagerduty.com --deploys-api https://api.github.com
```

Local Docker topologies (`grafana/otel-lgtm`, OTel Collector, Jaeger) and instrumentation guides for Next.js, TypeScript, Tauri/Rust IPC, and Go live in [`ops/`](./ops/) and [`docs/otel-prep/README.md`](./docs/otel-prep/README.md).

<details>
<summary><strong>Workbench CLI flags, MCP server usage, Domain Packs & Runtime capture</strong></summary>

### Workbench CLI flags (`npm run ui -- --help`)

| Flag | Purpose |
|---|---|
| `--port <n>` | Loopback port on `127.0.0.1` (default `4310`) |
| `--repo <path>`, `--ref <sha>`, `--app <id>`, `--entry <id>` | Target repository and entry point (read-only) |
| `--pack <module>` | Load a trusted domain pack module (`domainPack`) |
| `--otlp <file>` | Offline OTLP JSON/JSONL traces & logs (repeatable) |
| `--otlp-listen <port>` | Separate loopback OTLP HTTP/JSON receiver (`0` = ephemeral port) |
| `--otlp-out <file>` | Scrubbed OTLP JSONL export (`0600`, zero HMAC fingerprints, off git checkouts) |
| `--session-file <file>` | Write loopback URLs & ports JSON for parallel agent worktrees (zero secrets) |
| `--tempo <url>`, `--jaeger <url>`, `--loki <url>` | Trace and log backends |
| `--incident-host <host>`, `--incident-api <url>` | Incident source (reads `PLUMB_INCIDENT_TOKEN`) |
| `--deploys-api <url>` | Deployment history source (`PLUMB_DEPLOYS_TOKEN` optional) |
| `--recording <file>` | Local `sandbox_mock` runtime capture for `/runtime.html` |

### Traces & Domain Pack requirements

- Traces must carry `commit.sha` (or `vcs.commit.sha`) matching `--repo`/`--ref` for code mapping, plus consistent `service.name` (or `appServices` mapping in the pack).
- **A log line counts only with a `log.prefix` attribute.** Log bodies are masked, so set `log.prefix` to the fixed text at the start of the message, never a value from the request. Without it, a branch that only a log shows stays `Can't tell`.
- With the OpenTelemetry Node SDK, set `OTEL_RESOURCE_ATTRIBUTES=vcs.commit.sha=$(git rev-parse HEAD)` along with the two exporter variables above. HTTP entry points also need `http.route`, which web frameworks' instrumentation normally sets.
- See [`adapters/domain/example-bookshop/src/index.ts`](./adapters/domain/example-bookshop/src/index.ts) for a full domain pack (`identifierKinds`, `cardFacts`, `history`, `journeys`, `incidentServices`, `appServices`). Non-sensitive `history.identifierKind` values only; all-digit IDs are never sent in backend queries.

### MCP Server (`npm run mcp -- --help`)

```bash
export PLUMB_MCP_TOKEN="replace-with-16plus-char-secret"

# Loopback Streamable HTTP (Authorization: Bearer <token>)
npm run mcp -- --http --port 4174 --allowed-repo-root /path/to/repos

# Stdio transport (--silent suppresses npm stdout noise)
npm run --silent mcp -- --allowed-repo-root /path/to/repos --repo /path/to/repo --app my-app --otlp ./capture.json
```

Use `--allowed-repo-root <dir>` (or `PLUMB_MCP_ALLOWED_REPO_ROOTS`) to constrain `history_digest` paths; without it (unless `--unrestricted-repo-paths` is explicitly set), arbitrary `repoPath` calls are refused. `--audit-log <path>` appends sanitized `AuditRecord` JSONL entries.

See [`skills/plumb/SKILL.md`](./skills/plumb/SKILL.md) and [`docs/mcp-setup.example.json`](./docs/mcp-setup.example.json) for agent skill workflows (`detail: "summary"` first) and env-var setup.

### Runtime Breakpoint Capture (local `sandbox_mock` only)

```bash
PLUMB_SANDBOX=sandbox_mock node --inspect=127.0.0.1:9229 server.ts
node adapters/runtime/node-inspector/dist/cli.js \
  --inspector http://127.0.0.1:9229 --repo /path/to/repo --app my-app \
  --break app/api/price/route.ts:4 --watch qty --seconds 30 --out /tmp/run.json
npm run ui -- --repo /path/to/repo --app my-app --recording /tmp/run.json
```

Refuses non-local/non-sandbox environments and refuses writing `--out` inside the target repository or its worktrees.

</details>

<details>
<summary><strong>Verification suite & Monorepo workspace map (22 packages & adapters)</strong></summary>

### Verification Commands

```bash
npm run build             # Build all 22 workspaces
npm run typecheck         # Strict TypeScript check across all workspaces
npm run lint              # Adapter-isolation & personal-path check
npm test                  # Unit tests + Removal/Corruption twin suite
npm run test:determinism  # Byte-identical double-build check
npm run test:pii          # Default-deny masking & unmasked-replay refusal
```

Optional environment hooks for local integration suites (safely skipped when unset): `PLUMB_REPO_A`, `PLUMB_REPO_B`, `PLUMB_REPO_C`, `PLUMB_LIVE_OTEL_TEST=1`.

### Core Packages (`packages/`)

| Package | Responsibility |
|---|---|
| [`packages/core-model`](./packages/core-model) | Framework-agnostic schemas & validators (`EntryPoint`, `CodeMap`, `StepModel`, `HistoryLedger`, `VisualStage`, `MaskedField`) |
| [`packages/map-builder`](./packages/map-builder) | Deterministic `CodeMap` extraction via `git archive <sha>` and language adapters |
| [`packages/history-differ`](./packages/history-differ) | 3-tier `--first-parent` history classifier (`changed_path`, `edited_logic`, `outside_path`) |
| [`packages/masker`](./packages/masker) | Default-deny PII scrubber & ephemeral in-memory HMAC timeline fingerprinter |
| [`packages/evidence-engine`](./packages/evidence-engine) | Pure `stepThrough()`, `verdict()`, `compareStepModels()`, & `analyzeInstrumentationGaps()` (`R1`–`R10`, twin-tested) |
| [`packages/ui-workbench`](./packages/ui-workbench) | Loopback Vanilla ES Modules workbench UI, OTLP receiver, unified `plumb` CLI & API server |
| [`packages/mcp-server`](./packages/mcp-server) | Auth-gated loopback MCP server (stdio & HTTP) |

### Adapters (`adapters/`)

| Adapter | Responsibility |
|---|---|
| [`adapters/languages/typescript`](./adapters/languages/typescript) | TypeScript Compiler API AST extractor (`http_route`, `server_action`, `graphql_resolver`, `ui_trigger`, `ipc_invoke`) |
| [`adapters/languages/tauri-rust`](./adapters/languages/tauri-rust) | `tree-sitter-rust` IPC extractor linking frontend `invoke()` to `#[tauri::command]` |
| [`adapters/languages/go`](./adapters/languages/go) | `tree-sitter-go` AST extractor (`net/http`, Gin, Chi, gRPC) with no Go toolchain required |
| [`adapters/apm/tempo`](./adapters/apm/tempo) & [`adapters/logs/loki`](./adapters/logs/loki) | Grafana Tempo & Loki query/normalization adapters |
| [`adapters/apm/jaeger`](./adapters/apm/jaeger) & [`adapters/apm/otlp-file`](./adapters/apm/otlp-file) | Jaeger Query API and offline OTLP JSON/JSONL adapters |
| [`adapters/apm/datadog`](./adapters/apm/datadog) | Datadog APM trace adapter (library API) |
| [`adapters/ui-capture/playwright`](./adapters/ui-capture/playwright) | Read-only Playwright frame discovery & step linking for configured repositories |
| [`adapters/gateway/inline-capture`](./adapters/gateway/inline-capture) | Fail-closed read-only HTTP/GraphQL replay runner & flag-fork simulator (library API) |
| [`adapters/history/request-history`](./adapters/history/request-history) | Request history aggregation over searchable backends & OTLP captures |
| [`adapters/incident/pagerduty`](./adapters/incident/pagerduty) & [`adapters/deploys/github`](./adapters/deploys/github) | Masked incident & deployment window adapters |
| [`adapters/runtime/node-inspector`](./adapters/runtime/node-inspector) | Loopback V8 inspector capture CLI for `sandbox_mock` TypeScript processes |
| [`adapters/domain/example-bookshop`](./adapters/domain/example-bookshop) | Synthetic reference domain pack |

</details>

---

## Limits

**Not tested against live external services**

- Tempo, Jaeger, Loki, PagerDuty, and GitHub deployment adapters are tested against local mocks/stand-ins only — not live external SaaS instances.
- UI screenshots and walkthrough media above come from the built-in synthetic sample cases.

**Designed to return `"Can't tell"`**

- **Strict single service:** Only spans/logs under the matched entry service (or declared `appServices`) count as evidence; two services handling one route or two matching requests in one trace produce `"Can't tell"`.
- **Commit match required:** Traces missing a matching `commit.sha` produce no code steps.
- **Release window bounds:** Over 300 releases, unreadable release pages, or concurrent release list changes prevent an `Evidenced` deploy verdict.
- **Runtime capture scope:** Covers Node type-stripped TypeScript (`.ts`, `.mts`, `.cts`) only — not bundled/transpiled builds, worker threads, or child processes.

**Security & scrubbing boundaries**

- The UI workbench checks `Host` on loopback and has no user authentication; any local process on the host can query it while running.
- Passing remote URLs to `--tempo`, `--jaeger`, or `--loki` sends non-sensitive lookup IDs in search queries off-machine.
- Pattern scrubbing cannot detect arbitrary person names or plain-word tokens without structural cues.
- Replay eligibility inspects *recorded* telemetry only — uninstrumented writes are invisible.

---

## Documentation & License

- [Product Specification (`PRD.md`)](./PRD.md) · [Architecture (`ARCHITECTURE.md`)](./ARCHITECTURE.md) · [Decisions (`DECISIONS.md`)](./DECISIONS.md) · [Agent Rules (`AGENTS.md`)](./AGENTS.md)
- [OTel Instrumentation Guides](./docs/otel-prep/README.md) · [Go Guide](./docs/otel-prep/go.md) · [Multi-APM Backends](./docs/otel-prep/apm-backends.md)
- License: [MIT](./LICENSE)
