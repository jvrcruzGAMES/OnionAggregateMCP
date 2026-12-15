"""Playwright browser manager routed strictly through the isolated Tor SOCKS5 proxy."""

from __future__ import annotations

import asyncio
import os
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Optional
from urllib.parse import urlparse

from playwright.async_api import (
    Browser,
    BrowserContext,
    Page,
    Playwright,
    async_playwright,
)

from onion_aggregate_mcp.search.client import TOR_BROWSER_UA
from onion_aggregate_mcp.search.parser import is_onion

_SNAPSHOT_JS = """
(maxElements) => {
  document.querySelectorAll('[data-oa-ref]').forEach(el => el.removeAttribute('data-oa-ref'));

  const isVisible = (el) => {
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };

  const interactiveSelector = [
    'a[href]',
    'button',
    'input',
    'textarea',
    'select',
    'summary',
    '[role="button"]',
    '[role="link"]',
    '[role="textbox"]',
    '[role="checkbox"]',
    '[role="radio"]',
    '[role="combobox"]',
    '[role="menuitem"]',
    '[role="tab"]',
    '[contenteditable="true"]'
  ].join(',');

  const elements = [];
  let counter = 1;
  const seen = new Set();

  for (const el of document.querySelectorAll(interactiveSelector)) {
    if (counter > maxElements) break;
    if (seen.has(el) || !isVisible(el)) continue;
    seen.add(el);

    const ref = 'e' + counter++;
    el.setAttribute('data-oa-ref', ref);

    const tag = el.tagName.toLowerCase();
    const role = el.getAttribute('role') || '';
    const type = el.getAttribute('type') || '';
    const name = (
      el.getAttribute('aria-label') ||
      el.innerText ||
      el.getAttribute('placeholder') ||
      el.getAttribute('title') ||
      el.getAttribute('name') ||
      ''
    ).replace(/\\s+/g, ' ').trim().slice(0, 100);

    const info = {
      ref,
      tag,
      role,
      type,
      name,
    };

    if (tag === 'a') {
      info.href = (el.getAttribute('href') || '').slice(0, 200);
    }
    if (tag === 'input' || tag === 'textarea' || tag === 'select') {
      if (type !== 'password') {
        info.value = (el.value || '').slice(0, 100);
      }
      if (type === 'checkbox' || type === 'radio') {
        info.checked = Boolean(el.checked);
      }
      if (el.getAttribute('placeholder')) {
        info.placeholder = el.getAttribute('placeholder').slice(0, 80);
      }
    }
    if (el.disabled) {
      info.disabled = true;
    }

    elements.push(info);
  }

  const bodyText = (document.body ? document.body.innerText : '')
    .replace(/\\n{3,}/g, '\\n\\n')
    .trim()
    .slice(0, 6000);

  return {
    url: window.location.href,
    title: document.title || '',
    elements,
    bodyText
  };
}
"""


@dataclass(slots=True)
class ConsoleEntry:
    type: str
    text: str


@dataclass(slots=True)
class NetworkEntry:
    method: str
    url: str
    status: Optional[int]
    resource_type: str
    error: str = ""


class TorBrowserManager:
    """Manages a Playwright Chromium instance proxied through Tor SOCKS5."""

    def __init__(self, *, headless: bool = True, onion_only: bool = False) -> None:
        self.headless = headless
        self.onion_only = onion_only
        self._lock = asyncio.Lock()
        self._pw: Optional[Playwright] = None
        self._browser: Optional[Browser] = None
        self._context: Optional[BrowserContext] = None
        self._socks_port: Optional[int] = None
        self._pages: list[Page] = []
        self._active_idx: int = 0
        self._console: deque[ConsoleEntry] = deque(maxlen=200)
        self._network: deque[NetworkEntry] = deque(maxlen=200)

    def _attach_page_listeners(self, page: Page) -> None:
        def on_console(msg: Any) -> None:
            self._console.append(ConsoleEntry(type=msg.type, text=msg.text[:500]))

        def on_pageerror(err: Any) -> None:
            self._console.append(ConsoleEntry(type="pageerror", text=str(err)[:500]))

        def on_response(resp: Any) -> None:
            req = resp.request
            self._network.append(
                NetworkEntry(
                    method=req.method,
                    url=resp.url[:300],
                    status=resp.status,
                    resource_type=req.resource_type,
                )
            )

        def on_requestfailed(req: Any) -> None:
            self._network.append(
                NetworkEntry(
                    method=req.method,
                    url=req.url[:300],
                    status=None,
                    resource_type=req.resource_type,
                    error=str(req.failure or "failed")[:200],
                )
            )

        page.on("console", on_console)
        page.on("pageerror", on_pageerror)
        page.on("response", on_response)
        page.on("requestfailed", on_requestfailed)

    async def _create_context(self) -> BrowserContext:
        assert self._browser is not None
        context = await self._browser.new_context(
            user_agent=TOR_BROWSER_UA,
            viewport={"width": 1280, "height": 800},
            ignore_https_errors=True,
            java_script_enabled=True,
        )

        if self.onion_only:
            async def _onion_guard(route: Any) -> None:
                req_url = route.request.url
                parsed = urlparse(req_url)
                if parsed.scheme in ("http", "https") and not is_onion(req_url):
                    await route.abort("blockedbyclient")
                    return
                await route.continue_()

            await context.route("**/*", _onion_guard)

        return context

    async def _ensure_page(self, socks_port: int) -> Page:
        if self._browser is not None and self._socks_port != socks_port:
            await self._close_unlocked()

        if self._pw is None:
            self._pw = await async_playwright().start()

        if self._browser is None or not self._browser.is_connected():
            launch_args = [
                "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
                "--disable-blink-features=AutomationControlled",
                "--disable-dev-shm-usage",
            ]
            if Path("/.dockerenv").exists() or os.environ.get("PLAYWRIGHT_NO_SANDBOX") == "1":
                launch_args.append("--no-sandbox")
            self._browser = await self._pw.chromium.launch(
                headless=self.headless,
                proxy={"server": f"socks5://127.0.0.1:{socks_port}"},
                args=launch_args,
            )
            self._socks_port = socks_port

        if self._context is None:
            self._context = await self._create_context()

        # Prune closed pages
        self._pages = [p for p in self._pages if not p.is_closed()]
        if not self._pages:
            page = await self._context.new_page()
            self._attach_page_listeners(page)
            self._pages.append(page)
            self._active_idx = 0

        if self._active_idx >= len(self._pages):
            self._active_idx = len(self._pages) - 1

        return self._pages[self._active_idx]

    def _resolve_locator(
        self,
        page: Page,
        *,
        ref: Optional[str] = None,
        selector: Optional[str] = None,
    ):
        if ref:
            clean_ref = ref.strip().lstrip("@")
            return page.locator(f'[data-oa-ref="{clean_ref}"]').first
        if selector:
            return page.locator(selector).first
        raise ValueError("Either 'ref' (from browser_snapshot) or 'selector' must be provided.")

    async def _format_snapshot(self, page: Page, max_elements: int = 200) -> str:
        data = await page.evaluate(_SNAPSHOT_JS, max_elements)
        lines = [
            f"URL: {data['url']}",
            f"Title: {data['title']}",
            "",
            "Interactive Elements:",
        ]
        elements = data.get("elements") or []
        if not elements:
            lines.append("  (none)")
        else:
            for el in elements:
                parts = [f"[{el['ref']}]", el["tag"]]
                if el.get("role") and el["role"] != el["tag"]:
                    parts.append(f"role={el['role']}")
                if el.get("type"):
                    parts.append(f"type={el['type']}")
                if el.get("name"):
                    parts.append(f'"{el["name"]}"')
                if el.get("href"):
                    parts.append(f"href={el['href']}")
                if el.get("value"):
                    parts.append(f'value="{el["value"]}"')
                if el.get("placeholder") and not el.get("name"):
                    parts.append(f'placeholder="{el["placeholder"]}"')
                if el.get("checked") is True:
                    parts.append("[checked]")
                if el.get("disabled"):
                    parts.append("[disabled]")
                lines.append("  - " + " ".join(parts))

        body_text = data.get("bodyText") or ""
        if body_text:
            lines.extend(["", "Visible Text:", body_text])
        return "\n".join(lines)

    async def navigate(
        self,
        socks_port: int,
        url: str,
        *,
        wait_until: Literal["load", "domcontentloaded", "networkidle", "commit"] = "domcontentloaded",
        timeout_ms: int = 60000,
    ) -> dict[str, Any]:
        parsed = urlparse(url)
        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError(f"Unsupported URL scheme (must be http or https): {url}")
        if self.onion_only and not is_onion(url):
            raise ValueError(f"Blocked non-.onion URL in onion-only mode: {url}")

        async with self._lock:
            page = await self._ensure_page(socks_port)
            resp = await page.goto(url, wait_until=wait_until, timeout=timeout_ms)
            status = resp.status if resp else None
            snap = await self._format_snapshot(page)
            return {
                "status": status,
                "url": page.url,
                "title": await page.title(),
                "snapshot": snap,
            }

    async def go_back(self, socks_port: int, timeout_ms: int = 45000) -> str:
        async with self._lock:
            page = await self._ensure_page(socks_port)
            await page.go_back(wait_until="domcontentloaded", timeout=timeout_ms)
            return await self._format_snapshot(page)

    async def go_forward(self, socks_port: int, timeout_ms: int = 45000) -> str:
        async with self._lock:
            page = await self._ensure_page(socks_port)
            await page.go_forward(wait_until="domcontentloaded", timeout=timeout_ms)
            return await self._format_snapshot(page)

    async def snapshot(self, socks_port: int, max_elements: int = 200) -> str:
        async with self._lock:
            page = await self._ensure_page(socks_port)
            return await self._format_snapshot(page, max_elements=max_elements)

    async def screenshot(self, socks_port: int, *, full_page: bool = False) -> bytes:
        async with self._lock:
            page = await self._ensure_page(socks_port)
            return await page.screenshot(full_page=full_page, type="png")

    async def click(
        self,
        socks_port: int,
        *,
        ref: Optional[str] = None,
        selector: Optional[str] = None,
        button: Literal["left", "right", "middle"] = "left",
        double_click: bool = False,
        timeout_ms: int = 15000,
    ) -> str:
        async with self._lock:
            page = await self._ensure_page(socks_port)
            loc = self._resolve_locator(page, ref=ref, selector=selector)
            if double_click:
                await loc.dblclick(button=button, timeout=timeout_ms)
            else:
                await loc.click(button=button, timeout=timeout_ms)
            try:
                await page.wait_for_load_state("domcontentloaded", timeout=5000)
            except Exception:
                pass
            return await self._format_snapshot(page)

    async def type_text(
        self,
        socks_port: int,
        text: str,
        *,
        ref: Optional[str] = None,
        selector: Optional[str] = None,
        clear: bool = True,
        submit: bool = False,
        timeout_ms: int = 15000,
    ) -> str:
        async with self._lock:
            page = await self._ensure_page(socks_port)
            loc = self._resolve_locator(page, ref=ref, selector=selector)
            if clear:
                await loc.fill(text, timeout=timeout_ms)
            else:
                await loc.click(timeout=timeout_ms)
                await loc.type(text, timeout=timeout_ms)
            if submit:
                await loc.press("Enter", timeout=timeout_ms)
                try:
                    await page.wait_for_load_state("domcontentloaded", timeout=8000)
                except Exception:
                    pass
            return await self._format_snapshot(page)

    async def press_key(self, socks_port: int, key: str) -> str:
        async with self._lock:
            page = await self._ensure_page(socks_port)
            await page.keyboard.press(key)
            return await self._format_snapshot(page)

    async def select_option(
        self,
        socks_port: int,
        values: list[str],
        *,
        ref: Optional[str] = None,
        selector: Optional[str] = None,
        timeout_ms: int = 15000,
    ) -> str:
        async with self._lock:
            page = await self._ensure_page(socks_port)
            loc = self._resolve_locator(page, ref=ref, selector=selector)
            await loc.select_option(values, timeout=timeout_ms)
            return await self._format_snapshot(page)

    async def hover(
        self,
        socks_port: int,
        *,
        ref: Optional[str] = None,
        selector: Optional[str] = None,
        timeout_ms: int = 15000,
    ) -> str:
        async with self._lock:
            page = await self._ensure_page(socks_port)
            loc = self._resolve_locator(page, ref=ref, selector=selector)
            await loc.hover(timeout=timeout_ms)
            return await self._format_snapshot(page)

    async def scroll(
        self,
        socks_port: int,
        *,
        direction: Literal["down", "up", "top", "bottom"] = "down",
        amount: int = 600,
    ) -> str:
        async with self._lock:
            page = await self._ensure_page(socks_port)
            if direction == "top":
                await page.evaluate("window.scrollTo(0, 0)")
            elif direction == "bottom":
                await page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
            elif direction == "up":
                await page.evaluate(f"window.scrollBy(0, -{abs(amount)})")
            else:
                await page.evaluate(f"window.scrollBy(0, {abs(amount)})")
            return await self._format_snapshot(page)

    async def wait_for(
        self,
        socks_port: int,
        *,
        selector: Optional[str] = None,
        text: Optional[str] = None,
        time_ms: Optional[int] = None,
        timeout_ms: int = 30000,
    ) -> str:
        async with self._lock:
            page = await self._ensure_page(socks_port)
            if selector:
                await page.wait_for_selector(selector, timeout=timeout_ms)
            elif text:
                await page.get_by_text(text).first.wait_for(state="visible", timeout=timeout_ms)
            elif time_ms is not None:
                await page.wait_for_timeout(max(0, min(time_ms, 60000)))
            else:
                raise ValueError("Provide at least one of: 'selector', 'text', or 'time_ms'.")
            return await self._format_snapshot(page)

    async def evaluate(self, socks_port: int, script: str) -> Any:
        async with self._lock:
            page = await self._ensure_page(socks_port)
            return await page.evaluate(script)

    async def get_text(
        self,
        socks_port: int,
        *,
        selector: Optional[str] = None,
        html: bool = False,
        max_chars: int = 40000,
    ) -> str:
        async with self._lock:
            page = await self._ensure_page(socks_port)
            if selector:
                loc = page.locator(selector).first
                content = await (loc.inner_html() if html else loc.inner_text())
            else:
                content = await (page.content() if html else page.locator("body").inner_text())
            return content[:max_chars]

    async def manage_tabs(
        self,
        socks_port: int,
        action: Literal["list", "new", "select", "close"],
        *,
        index: Optional[int] = None,
        url: Optional[str] = None,
    ) -> dict[str, Any]:
        async with self._lock:
            await self._ensure_page(socks_port)
            assert self._context is not None

            if action == "new":
                page = await self._context.new_page()
                self._attach_page_listeners(page)
                self._pages.append(page)
                self._active_idx = len(self._pages) - 1
                if url:
                    if self.onion_only and not is_onion(url):
                        raise ValueError(f"Blocked non-.onion URL in onion-only mode: {url}")
                    await page.goto(url, wait_until="domcontentloaded", timeout=60000)
            elif action == "select":
                if index is None or index < 0 or index >= len(self._pages):
                    raise ValueError(f"Invalid tab index: {index}")
                self._active_idx = index
                await self._pages[self._active_idx].bring_to_front()
            elif action == "close":
                target_idx = self._active_idx if index is None else index
                if target_idx < 0 or target_idx >= len(self._pages):
                    raise ValueError(f"Invalid tab index: {target_idx}")
                page = self._pages.pop(target_idx)
                await page.close()
                if not self._pages:
                    new_page = await self._context.new_page()
                    self._attach_page_listeners(new_page)
                    self._pages.append(new_page)
                    self._active_idx = 0
                elif self._active_idx >= len(self._pages):
                    self._active_idx = len(self._pages) - 1

            tabs = []
            for idx, p in enumerate(self._pages):
                tabs.append(
                    {
                        "index": idx,
                        "active": idx == self._active_idx,
                        "url": p.url,
                        "title": await p.title(),
                    }
                )
            return {"active_index": self._active_idx, "tabs": tabs}

    async def get_console_messages(self, limit: int = 50) -> list[dict[str, str]]:
        items = list(self._console)[-max(1, limit) :]
        return [{"type": m.type, "text": m.text} for m in items]

    async def get_network_requests(self, limit: int = 50) -> list[dict[str, Any]]:
        items = list(self._network)[-max(1, limit) :]
        return [
            {
                "method": n.method,
                "url": n.url,
                "status": n.status,
                "resource_type": n.resource_type,
                "error": n.error,
            }
            for n in items
        ]

    async def reset_identity(self, socks_port: int) -> str:
        """Close the current browser context (wiping cookies/storage) and open a fresh one."""
        async with self._lock:
            for p in self._pages:
                if not p.is_closed():
                    await p.close()
            self._pages.clear()
            if self._context is not None:
                await self._context.close()
                self._context = None
            self._console.clear()
            self._network.clear()
            await self._ensure_page(socks_port)
            return "Browser context reset (cookies, storage, and tabs wiped)."

    async def _close_unlocked(self) -> None:
        for p in self._pages:
            try:
                if not p.is_closed():
                    await p.close()
            except Exception:
                pass
        self._pages.clear()
        if self._context is not None:
            try:
                await self._context.close()
            except Exception:
                pass
            self._context = None
        if self._browser is not None:
            try:
                await self._browser.close()
            except Exception:
                pass
            self._browser = None
        if self._pw is not None:
            try:
                await self._pw.stop()
            except Exception:
                pass
            self._pw = None
        self._socks_port = None
        self._console.clear()
        self._network.clear()

    async def close(self) -> None:
        async with self._lock:
            await self._close_unlocked()
