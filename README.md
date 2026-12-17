# ghost-forge

Deterministic browser API compiler, schema drift guard, and local live-replay MCP bridge.

`ghost-forge` turns undocumented web app JSON traffic (from `.har` files or passive Chrome MV3 sniffing) into:
1. **Live MCP tools** (`list_live_endpoints`, `inspect_endpoint`, `call_live_api`) that execute same-origin `fetch()` calls inside your authenticated Chrome tab.
2. **OpenTabs TypeScript + Zod plugins** ready to build and drop into the OpenTabs ecosystem.

Zero LLM tokens are spent on API discovery, path templating, schema inference, or drift detection. Everything runs locally and deterministically in Python + SQLite.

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

- **Deterministic Core (`sniffer_core.py`)**: 2-level response-shape path templating, English singularization for param naming, GraphQL/JSON-RPC normalization, dynamic `map<str, V>` schema accumulation, JSON Schema Draft-7 export, PII-safe skeletons, and EWMA + sustained `DriftMonitor`.
- **10-Second Offline Start (`har_loader.py`)**: Compile one or more `.har` exports into `forge.db` without installing the browser extension. Static assets, analytics/tracking hosts, and `Cookie`/`Authorization`/CSRF headers are stripped automatically.
- **Security-First Live Bridge (`ws_bridge.py` + `extension/`)**:
  - Loopback-only (`127.0.0.1:8765`), strict `Origin: chrome-extension://` check, constant-time Pairing Token handshake (`AUTH` -> `AUTH_OK`).
  - Auth headers are resolved inside the tab (`localStorage`/`sessionStorage`/cookie pointer) and never leave the browser. Nonce/HMAC endpoints are flagged `unreplayable: true`.
  - MCP `call_live_api` is **GET-only by default**, rate-limited (`1 req / 1.5s` per host), and runs `evaluate()` + `DriftMonitor` + `401/403 Auth Expired` checks on every response.
- **OpenTabs Exporter (`opentabs_exporter.py`)**: Compiles `forge.db` schemas into a standalone `opentabs-plugin-*` TypeScript package with JSON-Schema-safe Zod schemas.

## Built-in Account & Financial Safety Guard

The Chrome extension (`extension/safety_guard.js`, `background.js`, `popup.js`) enforces hard safety boundaries to protect sensitive accounts and financial sessions:

- **Hard Blocklist (`HARD_BLOCKLIST`)**: Permanently blocks sniffing, `page_hook.js` injection, and live replay on AI providers (`claude.ai`, `chatgpt.com`, `openai.com`, `gemini.google.com`, `aistudio.google.com`, `perplexity.ai`, `grok.com`), Auth/Mail/Cloud portals (`accounts.google.com`, `mail.google.com`, `myaccount.google.com`, `login.live.com`, `login.microsoftonline.com`, `appleid.apple.com`, `icloud.com`), banking/payment/crypto platforms (`paypal.com`, `stripe.com`, `binance.com`, `coinbase.com`, `momo.vn`, `zalopay.vn`, `vnpay.vn`, `vietcombank.com.vn`, `techcombank.com`, `mbbank.com.vn`, `acb.com.vn`, `tpb.vn`, `vpbank.com.vn`, `bidv.com.vn`, `vietinbank.vn`, and subdomains), as well as any hostname matching `bank`, `pay.`, `wallet`, `checkout`, or `auth.`.
- **Social / E-Commerce Caution Notice**: Major social and e-commerce platforms (`facebook.com`, `zalo.me`, `tiktok.com`, `shopee.vn`) remain opt-in but display an amber reminder in the popup recommending an incognito tab or secondary account when replaying requests.
- **30-Minute Auto-Disarm TTL**: Every enabled origin expires automatically after 30 minutes via `chrome.alarms`, unregistering its hook scripts and revoking its host permission while showing the remaining countdown in the popup.

## Requirements

- Python 3.10+
- 1 external package:

```bash
pip install websockets
```

## Quick Start

### 1. Offline HAR Compile (No Extension Required)

```bash
python cli.py compile trace.har --db forge.db
python cli.py export --target opentabs --out ./exported_plugin
```

### 2. Live Sniffing + Replay with Chrome MV3 Extension

1. Start the bridge once to generate/view your Pairing Token:
   ```bash
   python cli.py serve --ws-only
   ```
2. Open `chrome://extensions/`, enable **Developer mode**, click **Load unpacked**, and select the `extension/` folder.
3. Open the **Ghost Sniffer** popup, paste the Pairing Token, click **Save**, and enable sniffing on a target site.
4. Stop the `--ws-only` terminal (`Ctrl+C`) before connecting your MCP client so port `8765` is free.

### 3. Connect to an MCP Client (Antigravity, Roo Code, Cline, Claude Desktop)

Add `ghost-forge` to your MCP JSON configuration:

```json
{
  "mcpServers": {
    "ghost-forge": {
      "command": "python",
      "args": [
        "D:/Projects/ghost-forge/cli.py",
        "serve",
        "--db",
        "D:/Projects/ghost-forge/forge.db"
      ]
    }
  }
}
```

MCP exposes 3 fixed meta-tools:
- `list_live_endpoints`: List compiled endpoints, hit counts, `unreplayable` flags, and drift status.
- `inspect_endpoint`: View JSON Schema Draft-7, path/query params, PII-safe skeleton, and drift history.
- `call_live_api`: Execute a live same-origin `GET` call inside the open browser tab with real-time drift and `401` session checks. (Pass `--allow-mutations` to `serve` only if you intentionally need `POST`/`PUT`/`PATCH`/`DELETE`.)

## Project Layout

- `sniffer_core.py`: Pure-Python deterministic core (templating, schema accumulator, JSON Schema export, drift monitor).
- `forge_store.py`: SQLite persistence (`forge.db`) and lossless `S` / `DriftMonitor` serialization.
- `har_loader.py`: `.har` ingestion and static/tracking/secret filtering.
- `ws_bridge.py`: Loopback WebSocket bridge implementing `AUTH`, `PING`/`PONG`, `CAPTURED_API`, `REPLAY_FETCH`, `REPLAY_RESULT`.
- `mcp_server.py`: Zero-dependency MCP JSON-RPC 2.0 stdio server.
- `opentabs_exporter.py`: OpenTabs TypeScript + Zod plugin generator.
- `cli.py`: Unified CLI (`compile`, `export`, `serve`).
- `extension/`: Chrome Manifest V3 extension (`manifest.json`, `safety_guard.js`, `page_hook.js`, `content.js`, `background.js`, `popup.html`, `popup.js`).
