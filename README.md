# OnionAggregateMCP

An HTTP MCP (Streamable HTTP) server that gives AI models both:
1. **Multi-engine `.onion` search** across all 13 Ghost `.onion` search engines from [OnionAggregate](file:///C:/Users/jvrcruz/Projects/OnionAggregate.py) (`tor_search`, `tor_list_engines`), plus direct lightweight HTTP fetching (`tor_fetch`).
2. **Full Playwright Chromium browser automation** routed strictly through Tor SOCKS5 (`browser_navigate`, `browser_snapshot`, `browser_click`, `browser_type`, `browser_take_screenshot`, `browser_evaluate`, `browser_tabs`, etc.) — using Playwright's ref-based snapshot architecture.

## Features
- **Isolated Tor Lifecycle**: Reuses or automatically downloads the official Tor Expert Bundle (`dist.torproject.org`) and runs Tor on a non-default localhost SOCKS5 port (`19450–19550`) with `--AvoidDiskWrites 1` and an ephemeral data directory wiped on exit.
- **Zero DNS Leaks**: Launches Playwright Chromium with `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"` and `proxy={"server": "socks5://127.0.0.1:<port>"}` so all `.onion` and clearnet DNS resolution happens inside Tor.
- **13 Ghost `.onion` Search Engines**: Ahmia, Torch, TorDex, Tor66, OnionLand, Excavator, Amnesia, TheDeepSearches, Torland, Onionway, OSS, Not Evil, and Torgle — ranked with Okapi BM25 + multi-engine agreement + scam/mirror flagging.
- **Optional Strict `.onion`-Only Mode**: Pass `--onion-only` to block all clearnet HTTP/HTTPS requests in `browser_*` and `tor_fetch`.

## Installation

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e .
playwright install chromium
```

## Running with Docker Compose

```powershell
docker compose up -d --build
```

The container pre-bundles Chromium and the Tor Expert Bundle, binds `0.0.0.0:8765`, and exposes the Streamable HTTP MCP endpoint at `http://127.0.0.1:8765/mcp`.

To enable strict `.onion`-only mode in Docker, override `command` in `docker-compose.yml`:
```yaml
command: ["--host", "0.0.0.0", "--port", "8765", "--onion-only"]
```

## Running the HTTP MCP Server (Local)

```powershell
python -m onion_aggregate_mcp --host 127.0.0.1 --port 8765
```

The Streamable HTTP MCP endpoint is served at:
`http://127.0.0.1:8765/mcp`

### CLI Options
- `--host` (default `127.0.0.1`): Interface to bind.
- `--port` (default `8765`): HTTP port.
- `--path` (default `/mcp`): Streamable HTTP path.
- `--headed`: Show the Chromium browser window instead of headless mode.
- `--onion-only`: Block all non-`.onion` HTTP/HTTPS requests in browser and `tor_fetch`.
- `--lazy-tor`: Defer Tor startup until the first tool call instead of booting Tor in the background at startup.
- `--stateless`: Run Streamable HTTP in stateless mode.

### Example MCP Client Config (HTTP)

```json
{
  "mcpServers": {
    "onion-aggregate": {
      "url": "http://127.0.0.1:8765/mcp"
    }
  }
}
```

## Running via STDIO with `uvx`

You can run the server over `stdio` directly with `uvx` (no manual virtualenv setup needed; Chromium will be reused from Playwright's browser cache if already installed, or run `uvx --with playwright playwright install chromium` once):

```powershell
uvx --from C:\Users\jvrcruz\Projects\OnionAggregateMCP onion-aggregate-mcp --stdio
```

### Example MCP Client Config (`uvx` STDIO)

```json
{
  "mcpServers": {
    "onion-aggregate": {
      "command": "uvx",
      "args": [
        "--from",
        "C:\\Users\\jvrcruz\\Projects\\OnionAggregateMCP",
        "onion-aggregate-mcp",
        "--stdio"
      ]
    }
  }
}
```

You can also pass `--onion-only`, `--headed`, or `--lazy-tor` in `args`, or use `--transport stdio`.

## Available MCP Tools

### Tor & Search Engines
- `tor_status` — Check Tor installation, running state, SOCKS5 port, and bootstrap progress.
- `tor_new_identity` — Wipe browser state and restart Tor with a fresh ephemeral circuit.
- `tor_list_engines` — List all 13 Ghost `.onion` search engines.
- `tor_search` — Search across all 13 Ghost `.onion` engines in parallel with BM25 + agreement ranking.
- `tor_fetch` — Direct HTTP GET/POST over Tor SOCKS5h without launching Chromium.

### Playwright Tor Browser
- `browser_navigate` / `browser_navigate_back` / `browser_navigate_forward`
- `browser_snapshot` — Returns interactive elements with `[e1]`, `[e2]`, ... refs + visible text.
- `browser_take_screenshot` — Returns a PNG screenshot (`Image`).
- `browser_click` / `browser_type` / `browser_press_key` / `browser_select_option` / `browser_hover` / `browser_scroll`
- `browser_wait_for` / `browser_evaluate` / `browser_get_text`
- `browser_tabs` / `browser_console_messages` / `browser_network_requests` / `browser_close`

## Running Tests

```powershell
pytest -v
```
