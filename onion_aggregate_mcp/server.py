"""OnionAggregateMCP — HTTP MCP server for Tor search engines and Playwright over Tor."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import asdict
from typing import Any, Literal, Optional

from mcp.server.mcpserver import Image, MCPServer

from onion_aggregate_mcp.browser.manager import TorBrowserManager
from onion_aggregate_mcp.search.client import TorSearchClient, load_engines
from onion_aggregate_mcp.tor.manager import TorManager

SERVER_INSTRUCTIONS = (
    "OnionAggregateMCP provides two ways to access the Tor network:\n"
    "1. Multi-engine .onion search (`tor_search`, `tor_list_engines`) using the 13 Ghost "
    "search engines from OnionAggregate, plus direct lightweight HTTP fetching (`tor_fetch`).\n"
    "2. Full Playwright Chromium browser automation routed strictly through Tor SOCKS5 "
    "(`browser_navigate`, `browser_snapshot`, `browser_click`, `browser_type`, "
    "`browser_take_screenshot`, `browser_evaluate`, `browser_tabs`, etc.).\n"
    "Use `browser_snapshot` (or the snapshot returned by `browser_navigate`) to obtain "
    "element `ref` IDs like `e1`, `e2` before calling `browser_click` or `browser_type`."
)


def create_mcp_server(
    *,
    headless: bool = True,
    onion_only: bool = False,
    start_tor_on_boot: bool = True,
) -> MCPServer:
    """Create and configure the OnionAggregateMCP server instance."""
    tor_manager = TorManager()
    browser_manager = TorBrowserManager(headless=headless, onion_only=onion_only)
    boot_task: Optional[asyncio.Task[int]] = None

    async def _require_tor_port() -> int:
        nonlocal boot_task
        if tor_manager.is_running() and tor_manager.socks_port is not None and tor_manager.bootstrap_pct >= 100:
            return tor_manager.socks_port
        if boot_task is not None and not boot_task.done():
            return await boot_task
        return await asyncio.to_thread(tor_manager.ensure_started)

    @asynccontextmanager
    async def lifespan(_server: MCPServer):
        nonlocal boot_task
        if start_tor_on_boot:
            boot_task = asyncio.create_task(asyncio.to_thread(tor_manager.ensure_started))
        try:
            yield
        finally:
            if boot_task is not None and not boot_task.done():
                boot_task.cancel()
            await browser_manager.close()
            tor_manager.stop()

    mcp = MCPServer(
        name="OnionAggregateMCP",
        title="OnionAggregate Tor & Playwright MCP",
        description=(
            "HTTP MCP server for searching the Tor network via 13 Ghost .onion search engines "
            "and full Playwright browser automation over Tor."
        ),
        instructions=SERVER_INSTRUCTIONS,
        version="0.1.0",
        lifespan=lifespan,
    )

    # ------------------------------------------------------------------
    # Tor lifecycle & search engine tools
    # ------------------------------------------------------------------

    @mcp.tool()
    async def tor_status(start_if_stopped: bool = False) -> dict[str, Any]:
        """Check the isolated Tor daemon status, SOCKS5 port, and bootstrap progress.

        Args:
            start_if_stopped: If True, download/start Tor and wait for 100% bootstrap if not running.
        """
        if start_if_stopped:
            await _require_tor_port()
        return {
            "installed": tor_manager.is_tor_installed(),
            "running": tor_manager.is_running(),
            "socks_port": tor_manager.socks_port,
            "bootstrap_pct": tor_manager.bootstrap_pct,
            "bootstrap_phase": tor_manager.bootstrap_phase,
            "onion_only_browser": onion_only,
            "last_error": tor_manager.last_error,
        }

    @mcp.tool()
    async def tor_new_identity() -> dict[str, Any]:
        """Wipe browser cookies/storage and restart Tor on a fresh ephemeral circuit."""
        await browser_manager.close()
        tor_manager.stop()
        port = await asyncio.to_thread(tor_manager.ensure_started)
        return {
            "status": "ok",
            "socks_port": port,
            "message": "Tor restarted with fresh ephemeral data directory and browser state wiped.",
        }

    @mcp.tool()
    async def tor_list_engines() -> list[dict[str, Any]]:
        """List all bundled Ghost .onion search engines from OnionAggregate."""
        engines = load_engines()
        return [
            {
                "id": e["id"],
                "name": e["name"],
                "baseUrl": e["baseUrl"],
                "trust": e.get("trust", 1),
                "note": e.get("note", ""),
            }
            for e in engines
        ]

    @mcp.tool()
    async def tor_search(
        query: str,
        engines: Optional[list[str]] = None,
        page: int = 1,
        max_results: int = 30,
    ) -> dict[str, Any]:
        """Search the Tor network across OnionAggregate's 13 Ghost .onion search engines in parallel.

        Results are deduplicated, ranked with Okapi BM25 + multi-engine agreement, and flagged
        for obvious scam/mirror patterns.

        Args:
            query: Search query string.
            engines: Optional list of engine IDs (e.g. ["ahmia", "torch"]). Defaults to all 13.
            page: 1-based result page number.
            max_results: Maximum number of ranked results to return (1-100).
        """
        if not query.strip():
            raise ValueError("Search query cannot be empty.")
        port = await _require_tor_port()
        client = TorSearchClient(socks_port=port)
        rows, reports = await asyncio.to_thread(
            client.search,
            query,
            engine_ids=engines,
            page=max(1, page),
        )
        limit = max(1, min(max_results, 100))
        return {
            "query": query,
            "page": max(1, page),
            "total_results": len(rows),
            "results": [asdict(r) for r in rows[:limit]],
            "engine_reports": [asdict(rep) for rep in reports],
        }

    @mcp.tool()
    async def tor_fetch(
        url: str,
        method: str = "GET",
        headers: Optional[dict[str, str]] = None,
        body: Optional[str] = None,
        max_chars: int = 40000,
    ) -> dict[str, Any]:
        """Fetch an HTTP/HTTPS URL directly over Tor SOCKS5h without launching a browser.

        Useful for fast, lightweight retrieval of .onion pages or APIs.

        Args:
            url: Target http:// or https:// URL (.onion or clearnet over Tor).
            method: HTTP method (GET, POST, etc.).
            headers: Optional extra request headers.
            body: Optional request body for POST/PUT.
            max_chars: Maximum characters to return for text and raw_html.
        """
        port = await _require_tor_port()
        client = TorSearchClient(socks_port=port)
        res = await asyncio.to_thread(
            client.fetch,
            url,
            method=method,
            headers=headers,
            body=body,
            onion_only=onion_only,
            max_chars=max(500, min(max_chars, 200000)),
        )
        return asdict(res)

    # ------------------------------------------------------------------
    # Playwright-style Tor browser tools
    # ------------------------------------------------------------------

    @mcp.tool()
    async def browser_navigate(
        url: str,
        wait_until: Literal["load", "domcontentloaded", "networkidle", "commit"] = "domcontentloaded",
        timeout_ms: int = 60000,
    ) -> dict[str, Any]:
        """Navigate the Tor-proxied Chromium browser to a URL and return an element snapshot.

        Args:
            url: Destination URL (e.g. http://...onion or https://...).
            wait_until: Playwright load state to wait for.
            timeout_ms: Navigation timeout in milliseconds (default 60000 for Tor latency).
        """
        port = await _require_tor_port()
        return await browser_manager.navigate(
            port, url, wait_until=wait_until, timeout_ms=timeout_ms
        )

    @mcp.tool()
    async def browser_navigate_back() -> str:
        """Navigate back to the previous page in browser history."""
        port = await _require_tor_port()
        return await browser_manager.go_back(port)

    @mcp.tool()
    async def browser_navigate_forward() -> str:
        """Navigate forward to the next page in browser history."""
        port = await _require_tor_port()
        return await browser_manager.go_forward(port)

    @mcp.tool()
    async def browser_snapshot(max_elements: int = 200) -> str:
        """Capture an interactive element snapshot (with `ref` IDs like e1, e2) and visible text."""
        port = await _require_tor_port()
        return await browser_manager.snapshot(port, max_elements=max_elements)

    @mcp.tool()
    async def browser_take_screenshot(full_page: bool = False) -> Image:
        """Take a PNG screenshot of the current browser page.

        Args:
            full_page: Capture the full scrollable page instead of just the viewport.
        """
        port = await _require_tor_port()
        png = await browser_manager.screenshot(port, full_page=full_page)
        return Image(data=png, format="png")

    @mcp.tool()
    async def browser_click(
        ref: Optional[str] = None,
        selector: Optional[str] = None,
        button: Literal["left", "right", "middle"] = "left",
        double_click: bool = False,
    ) -> str:
        """Click an element by `ref` (from `browser_snapshot`) or CSS/Playwright `selector`."""
        port = await _require_tor_port()
        return await browser_manager.click(
            port, ref=ref, selector=selector, button=button, double_click=double_click
        )

    @mcp.tool()
    async def browser_type(
        text: str,
        ref: Optional[str] = None,
        selector: Optional[str] = None,
        clear: bool = True,
        submit: bool = False,
    ) -> str:
        """Type text into an input or textarea by `ref` or `selector`.

        Args:
            text: Text to enter.
            ref: Element ref from `browser_snapshot` (e.g. "e2").
            selector: Fallback CSS/Playwright selector if `ref` is omitted.
            clear: Clear existing text before typing (default True).
            submit: Press Enter after typing (default False).
        """
        port = await _require_tor_port()
        return await browser_manager.type_text(
            port, text, ref=ref, selector=selector, clear=clear, submit=submit
        )

    @mcp.tool()
    async def browser_press_key(key: str) -> str:
        """Press a keyboard key (e.g. 'Enter', 'Tab', 'Escape', 'PageDown')."""
        port = await _require_tor_port()
        return await browser_manager.press_key(port, key)

    @mcp.tool()
    async def browser_select_option(
        values: list[str],
        ref: Optional[str] = None,
        selector: Optional[str] = None,
    ) -> str:
        """Select option value(s) in a `<select>` dropdown by `ref` or `selector`."""
        port = await _require_tor_port()
        return await browser_manager.select_option(port, values, ref=ref, selector=selector)

    @mcp.tool()
    async def browser_hover(
        ref: Optional[str] = None,
        selector: Optional[str] = None,
    ) -> str:
        """Hover over an element by `ref` or `selector`."""
        port = await _require_tor_port()
        return await browser_manager.hover(port, ref=ref, selector=selector)

    @mcp.tool()
    async def browser_scroll(
        direction: Literal["down", "up", "top", "bottom"] = "down",
        amount: int = 600,
    ) -> str:
        """Scroll the current page (`down`, `up`, `top`, or `bottom`)."""
        port = await _require_tor_port()
        return await browser_manager.scroll(port, direction=direction, amount=amount)

    @mcp.tool()
    async def browser_wait_for(
        selector: Optional[str] = None,
        text: Optional[str] = None,
        time_ms: Optional[int] = None,
        timeout_ms: int = 30000,
    ) -> str:
        """Wait for a CSS selector, visible text, or fixed milliseconds, then return a snapshot."""
        port = await _require_tor_port()
        return await browser_manager.wait_for(
            port, selector=selector, text=text, time_ms=time_ms, timeout_ms=timeout_ms
        )

    @mcp.tool()
    async def browser_evaluate(script: str) -> Any:
        """Evaluate JavaScript in the current page context and return the result."""
        port = await _require_tor_port()
        return await browser_manager.evaluate(port, script)

    @mcp.tool()
    async def browser_get_text(
        selector: Optional[str] = None,
        html: bool = False,
        max_chars: int = 40000,
    ) -> str:
        """Extract visible text (or HTML) from the full page or a specific CSS selector."""
        port = await _require_tor_port()
        return await browser_manager.get_text(
            port, selector=selector, html=html, max_chars=max_chars
        )

    @mcp.tool()
    async def browser_tabs(
        action: Literal["list", "new", "select", "close"] = "list",
        index: Optional[int] = None,
        url: Optional[str] = None,
    ) -> dict[str, Any]:
        """List, open (`new`), switch (`select`), or `close` browser tabs."""
        port = await _require_tor_port()
        return await browser_manager.manage_tabs(port, action, index=index, url=url)

    @mcp.tool()
    async def browser_console_messages(limit: int = 50) -> list[dict[str, str]]:
        """Return recent browser console messages and uncaught page errors."""
        return await browser_manager.get_console_messages(limit=limit)

    @mcp.tool()
    async def browser_network_requests(limit: int = 50) -> list[dict[str, Any]]:
        """Return recent network requests and responses made by the browser."""
        return await browser_manager.get_network_requests(limit=limit)

    @mcp.tool()
    async def browser_close() -> str:
        """Close the Playwright browser and wipe all tabs, cookies, and storage in RAM."""
        await browser_manager.close()
        return "Browser closed and ephemeral session state wiped."

    return mcp
