# ghost-forge `v0.3.0`

Deterministic browser API compiler, offline Auto-Mock Server, 1-Click background Bridge shortcut, schema drift guard, OpenTabs plugin exporter, and local live-replay MCP bridge.

<img width="960" height="540" alt="ghost-forge v0.3.0 Auto-Mock Server showing domain filters, WebSocket/SSE sessions, and captured REST routes" src="https://github.com/user-attachments/assets/43f45726-7f21-4adc-8911-2e2b6c10c07e" />

`ghost-forge` turns undocumented web app JSON traffic (from `.har` files or passive Chrome MV3 sniffing) into:
1. **Live MCP tools** (`list_live_endpoints`, `inspect_endpoint`, `call_live_api`) that execute same-origin `fetch()` calls inside your open Chrome tab.
2. **OpenTabs TypeScript + Zod plugins** (packages for the [OpenTabs](https://opentabs.dev) browser-plugin ecosystem) ready to build and load without writing schemas by hand.

Zero LLM tokens are spent on API discovery, path templating, schema inference, or drift detection. Everything runs locally and deterministically in Python + SQLite.

## What's New in `v0.3.0`

- **WebSocket & SSE Time-Series Capture (`extension/page_hook.js`, `content.js`, `background.js`, `popup.html`, `popup.js`, `ws_bridge.py`, `forge_store.py`)**: Hooks `window.WebSocket` (`in`/`out`) and `window.EventSource` (`in`, including named events) using `Proxy` + safe `try/catch` wrappers so native browser exceptions are preserved. Skips binary frames and loopback targets, redacts sensitive URL query parameters and JSON/text payloads, records monotonic `delta_ms`, batches IPC flushes, and enforces hard caps (`64 KiB/frame`, `500 frames/session`, `2 MiB/session`, `20 sessions/host` ring-buffer) while updating per-tab Popup counters.
- **Offline Time-Series Replay (`ws_replay.py`, `cli.py replay-ws`, `mock_server.py`)**: Replays recorded WS sessions on loopback `ws://127.0.0.1:8767` using `asyncio` + `websockets` (0 new dependencies) with `--speed`, `--loop`, `--max-delay` (default `5.0s`, `<= 0` unlimited), `--domain`, `--session`, and `--list`. Loads all frames into RAM and immediately closes the `?mode=ro` SQLite connection before sleeping so concurrent writes never block. `mock_server.py` displays WS/SSE sessions on `GET /`, hot-reloads via WAL signature, exposes `/__mock/ws-sessions`, and serves stdlib SSE replay at `/__mock/sse/<session_id>`.
- **Backward-Compatible Schema & Clean Prune (`forge_store.py`, `cli.py prune`)**: Adds `ws_sessions` and `ws_frames` tables without touching existing REST data; `prune --domain` and `prune --all --yes` remove matching WS/SSE sessions and frames cleanly with zero orphan rows.

## What's New in `v0.2.1`

- **2-Tier Extension Safety Guard & Per-Session Override (`extension/safety_guard.js`, `background.js`, `popup.html`, `popup.js`)**: Separates exact/suffix `hard-lock` rules (core AI/Auth/Banking/local/LAN) from label/segment-boundary `heuristic` keywords to eliminate false positives. Popup shows the exact matched rule/reason and adds a per-session unlock checkbox stored strictly in RAM / `chrome.storage.session` (never `chrome.storage.local`).
- **Per-Tab Capture / Drop Statistics (`extension/page_hook.js`, `content.js`, `background.js`, `popup.html`, `popup.js`)**: Displays live in-memory counters (`Đã bắt: X gói | Đã bỏ: Y gói`) with breakdown by drop reason (`non-JSON`, `cross-site`, `nhiễu/tracker`, `quá lớn`, `bridge offline`, `khác`). Auto-resets on reload, navigation, tab close, or sniff disarm.
- **WAL-Aware Mock Server Hot-Reload (`mock_server.py`)**: Tracks `(mtime_ns, size)` for both `forge.db` and `forge.db-wal`, atomically reloading read-only (`?mode=ro`) routes under a `threading.Lock` without restarting. Keeps serving previous routes if SQLite reports a transient lock/read error.

## Architecture

```text
Chrome Tab (MAIN world) <-- page_hook.js / content.js --> MV3 background.js
                                                                |
                                            ws://127.0.0.1:8765 (Origin + Pairing Token)
                                                                |
AI Agent (MCP stdio) <---> mcp_server.py <---> ws_bridge.py <---> sniffer_core.py <---> forge.db (SQLite)
                                                                                              |
                                                                                   opentabs_exporter.py
```

## Key Features

- **Deterministic Core (`sniffer_core.py`)**: Response-shape path templating (full trie collapse for `.har` compilation; segment heuristics for live traffic), English singularization for param naming, GraphQL/JSON-RPC normalization, dynamic `map<str, V>` schema accumulation, JSON Schema Draft-7 export, structural skeletons, and EWMA + sustained `DriftMonitor`.
- **Offline HAR Compile (`har_loader.py`)**: Compile one or more `.har` exports into `forge.db` without installing the browser extension. Static assets, analytics/tracking hosts, sensitive hosts, and auth headers are stripped automatically.
- **Defense-in-Depth Live Bridge (`ws_bridge.py` + `extension/`)**:
  - Loopback-only (`127.0.0.1:8765`), `Origin: chrome-extension://` gate (optionally pinned to a single extension ID via `--allowed-ext-id`), constant-time Pairing Token handshake (`AUTH` -> `AUTH_OK`).
  - **Built-in Account & Financial Safety Guard**: Both the Chrome extension (`safety_guard.js`) and the Python server (`forge_store.is_sensitive_host`) block sensitive domains (AI platforms, email/SSO/cloud consoles, banking/crypto/payment sites, private LAN IPs). Sniffing is opt-in per origin and auto-disarms after 30 minutes (`chrome.alarms`).
  - **Data Hygiene**: Best-effort PII minimization: only an explicit allow-list of request headers is retained, sensitive query/body keys and dynamic path segments are scrubbed before writing to `forge.db`. Note that `call_live_api` returns the live upstream JSON response (capped at 128 KiB) directly to your local MCP client.
  - **Read-Only Default**: `call_live_api` allows `GET` only by default, enforces a per-host rate limit (`1 req / 1.5s`), blocks path traversal (`..` / `%2e`), caps response size returned to the LLM, and runs `DriftMonitor` + `401/403 Auth Expired` checks on every call.
- **Local Auto-Mock Server (`mock_server.py`)**: 100% Python stdlib HTTP server opening `forge.db` strictly read-only (`mode=ro`) to serve deterministic JSON Schema Draft-7 mock responses offline on `127.0.0.1:8766` (loopback-only Host check + CORS for localhost).
- **1-Click Background Bridge Shortcut (`shortcut_win.py` + `ws_bridge.py`)**: Creates Windows `.lnk` shortcuts launching `pythonw.exe` silently with Win32 64-bit singleton Mutex, rotating redacted `bridge.log`, clean `stop` Named Event, and real-activity idle auto-exit (no Registry edits, no System Tray deps).
- **OpenTabs Exporter (`opentabs_exporter.py`)**: Compiles `forge.db` schemas into a standalone `opentabs-plugin-*` TypeScript + Zod package.

## Requirements

- Python 3.10+
- 1 external dependency:

```bash
pip install -r requirements.txt
```

## Quick Start

### 1. Offline HAR Compile (No Extension Required)

```bash
python cli.py compile trace.har --db forge.db
python cli.py export --target opentabs --out ./exported_plugin
```

*(On macOS/Linux, use `python3` if `python` is not mapped to Python 3.)*

### 2. Pair the Chrome MV3 Extension

1. Print (or initialize) your persistent Pairing Token without starting the server:
   ```bash
   python cli.py token --db forge.db
   ```
   *(You can also override it via the `FORGE_PAIRING_TOKEN` environment variable.)*
2. Open `chrome://extensions/`, enable **Developer mode**, click **Load unpacked**, and select the `extension/` folder.
3. Open the **Ghost Sniffer** popup, paste the Pairing Token, and click **Save**.
4. Navigate to a non-sensitive target site, enable sniffing for that origin (auto-disarms after 30 minutes), and click around once to capture endpoints into `forge.db`.

### 3. Connect to an MCP Client (Antigravity, Roo Code, Cline, Claude Desktop)

Add `ghost-forge` to your MCP JSON configuration, replacing `/path/to/ghost-forge` with your actual clone path:

```json
{
  "mcpServers": {
    "ghost-forge": {
      "command": "python",
      "args": [
        "/path/to/ghost-forge/cli.py",
        "serve",
        "--db",
        "/path/to/ghost-forge/forge.db"
      ]
    }
  }
}
```

Optional flags for `serve`:
- `--allowed-ext-id <id>`: Pin the WebSocket Origin gate to your exact unpacked Chrome extension ID.
- `--port <port>`: Use an alternate loopback port (default `8765`).
- `--rate-limit <sec>`: Per-host minimum interval between live calls (default `1.5`).
- `--allow-mutations`: Permit `POST`/`PUT`/`PATCH`/`DELETE` via `call_live_api` (off by default).

MCP exposes 3 fixed meta-tools:
- `list_live_endpoints`: Browse compiled endpoints, hit counts, `unreplayable` flags, and drift status.
- `inspect_endpoint`: View JSON Schema Draft-7, path/query params, structural skeleton, and drift history.
- `call_live_api`: Execute a live same-origin `GET` call inside the open browser tab with real-time drift and `401/403` session checks.

### 4. Re-Baseline a Drifted Endpoint

If an upstream API legitimately changes its JSON schema and `DriftMonitor` marks it `BROKEN`, reset its baseline cleanly:

```bash
python cli.py reset-schema <endpoint_id> --db forge.db
```

### 5. Local Auto-Mock Server (Offline, 100% stdlib)

Serve deterministic mock responses generated from compiled JSON Schema Draft-7 in `forge.db` (opened strictly read-only via SQLite URI `mode=ro`, safe to run alongside the live Bridge):

```bash
python cli.py mock [--db forge.db] [--port 8766] [--seed 42] [--domain <host>]
```

- Health check: `GET http://127.0.0.1:8766/__mock/health`
- Route list: `GET http://127.0.0.1:8766/__mock/routes`
- Seed is computed per `(seed, method, path_template)` with SHA-256 so responses are deterministic regardless of call order or `PYTHONHASHSEED`.
- Security: binds strictly to `127.0.0.1`, rejects non-loopback `Host` headers (`403 Forbidden`), and allows CORS only for `http://localhost:*` and `http://127.0.0.1:*`.

### 6. Time-Series WebSocket & SSE Replay (Offline)

Replay recorded WebSocket sessions by original `delta_ms` timing on a dedicated loopback port (`127.0.0.1:8767`, read-only `?mode=ro`, 0 new dependencies):

```bash
python cli.py replay-ws --list [--db forge.db] [--domain <host>]
python cli.py replay-ws [--db forge.db] [--port 8767] [--speed 1.0] [--loop] [--max-delay 5.0] [--domain <host>] [--session <id>]
```

- Connect to `ws://127.0.0.1:8767/session/<session_id>` (or `/<original_path>` or `/`). Per-connection query overrides: `?speed=2.0&loop=1&max_delay=5.0`.
- Captured SSE sessions can also be replayed directly from `mock_server.py` at `http://127.0.0.1:8766/__mock/sse/<session_id>?speed=1.0&loop=0`.

### 7. 1-Click Background Bridge Shortcut (Windows)

Launch the standalone WebSocket Bridge silently via `pythonw.exe` (no console window, Win32 64-bit singleton Mutex, rotating `bridge.log` with secret redaction, and idle auto-exit after `1800s` without real `CAPTURED_API` / `REPLAY_FETCH` / `REPLAY_RESULT` traffic - `PING`/`PONG` does not reset idle):

```bash
python cli.py install-shortcut [--desktop-only | --startmenu-only] [--port 8765] [--idle-timeout 1800]
python cli.py shortcut-status
python cli.py uninstall-shortcut
python cli.py stop [--port 8765]
```

*(Note: Background Bridge `--ws-only` and MCP stdio `cli.py serve` both default to port `8765`. Stop the background Bridge with `python cli.py stop --port 8765` before starting MCP on `8765`, or run one of them on a different `--port`. The `WSBridge` class itself defaults to `idle_timeout=0`, so MCP mode never auto-exits.)*

## Threat Model & Known Limitations

- **Single-process WS Bridge**: `serve` binds `127.0.0.1:8765` inside the MCP server process. Running two MCP clients simultaneously on the same port will fail fast with a clear port-in-use error; pass `--port` or keep one active bridge.
- **Same-origin replay constraint**: SPAs that call a separate API subdomain (e.g. `api.example.com` from `www.example.com`) require a tab open on the target origin for same-origin `fetch()` replay.
- **Local trust boundary**: `forge.db` stores your Pairing Token and learned endpoint metadata locally (excluded via `.gitignore`). Never commit or share `forge.db`.
- **Site Terms of Service**: Automated replay runs inside your own authenticated browser session. Respect target website Terms of Service and rate limits; do not run aggressive replay loops on primary personal accounts.

## Project Layout

- `sniffer_core.py`: Pure-Python deterministic core (templating, schema accumulator, JSON Schema export, drift monitor).
- `forge_store.py`: SQLite persistence (`forge.db`), sensitive host/key/header scrubbing, and lossless `S` / `DriftMonitor` serialization.
- `har_loader.py`: `.har` ingestion and static/tracking/secret filtering.
- `ws_bridge.py`: Loopback WebSocket bridge (`AUTH`, `PING`/`PONG`, `CAPTURED_API`, `REPLAY_FETCH`, `REPLAY_RESULT`), Win32 64-bit singleton lock, Named Event `stop`, rotating redacted `bridge.log`, `pythonw` safety, and idle auto-exit.
- `mock_server.py`: 100% stdlib offline Auto-Mock HTTP server (`mode=ro` SQLite reader + deterministic Draft-7 mock generator + WS/SSE index & stdlib SSE replay).
- `ws_replay.py`: Loopback-only `asyncio` + `websockets` Time-Series WebSocket Replay server (`?mode=ro`, `--speed`, `--loop`, `--max-delay`, `--list`).
- `shortcut_win.py`: 100% stdlib Windows `.lnk` shortcut manager (`pythonw.exe`, COM `SpecialFolders`).
- `mcp_server.py`: Zero-dependency MCP JSON-RPC 2.0 stdio server (`v0.3.0`).
- `opentabs_exporter.py`: OpenTabs TypeScript + Zod plugin generator.
- `cli.py`: Unified CLI (`compile`, `export`, `serve`, `mock`, `replay-ws`, `stop`, `install-shortcut`, `uninstall-shortcut`, `shortcut-status`, `token`, `reset-schema`, `prune`, `--version`).
- `tests/`: Offline `unittest` / `pytest`-compatible test suite (`test_mock_server.py`, `test_bridge_lifecycle.py`, `test_shortcut_win.py`, `test_prune.py`, `test_ws_capture_replay.py`).
- `extension/`: Chrome Manifest V3 extension (`manifest.json`, `safety_guard.js`, `page_hook.js`, `content.js`, `background.js`, `popup.html`, `popup.js`, `icon.png`).

## License

MIT License. See [LICENSE](LICENSE).
