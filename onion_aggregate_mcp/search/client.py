"""Tor-isolated multi-engine Ghost search orchestrator and direct Tor HTTP fetcher."""

from __future__ import annotations

import json
import math
import re
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import quote, urlencode, urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from onion_aggregate_mcp.search.parser import (
    RawResult,
    is_onion,
    looks_like_captcha,
    parse_engine_html,
)

# Fixed Tor Browser ESR User-Agent — uniform fingerprint, no rotation
TOR_BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; rv:140.0) Gecko/20100101 Firefox/140.0"

BM25_K1 = 1.2
BM25_B = 0.75
ENGINE_AGREEMENT_WEIGHT = 2.0
TRUST_WEIGHT = 0.5


@dataclass(slots=True)
class EngineReport:
    engine_id: str
    engine_name: str
    status: str  # "ok" | "error" | "captcha" | "empty"
    count: int = 0
    elapsed_ms: int = 0
    error: str = ""


@dataclass(slots=True)
class ResultRow:
    key: str
    url: str
    title: str
    snippet: str
    onion: bool
    engines: list[str] = field(default_factory=list)
    trust_score: float = 0.0
    bm25_score: float = 0.0
    final_score: float = 0.0
    scam_flag: Optional[str] = None


@dataclass(slots=True)
class TorFetchResult:
    url: str
    final_url: str
    status_code: int
    content_type: str
    elapsed_ms: int
    title: str
    text: str
    raw_html: str


def load_engines() -> list[dict]:
    """Load the bundled Ghost engine registry (engines.json)."""
    path = Path(__file__).resolve().parent / "engines.json"
    if not path.is_file():
        raise FileNotFoundError(f"Could not locate bundled engines.json at {path}")
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return [e for e in data.get("engines", []) if e.get("enabled", True)]


def adapt_query(query: str, contract: Optional[dict]) -> str:
    """Adapt query to an engine's maxTerms and maxQueryLength contract."""
    cleaned = re.sub(r"\s+", " ", query).strip()
    if not contract:
        return cleaned
    max_terms = contract.get("maxTerms")
    if isinstance(max_terms, int) and max_terms > 0:
        terms = cleaned.split(" ")
        if len(terms) > max_terms:
            cleaned = " ".join(terms[:max_terms])
    max_len = contract.get("maxQueryLength")
    if isinstance(max_len, int) and max_len > 0 and len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip()
    return cleaned


def render_url(template: str, base: str, q: str, page: int = 1) -> str:
    return (
        template.replace("{base}", base)
        .replace("{q}", quote(q, safe=""))
        .replace("{page}", str(page))
        .replace("{start}", str((page - 1) * 10))
    )


def normalise_key(url: str) -> str:
    try:
        parsed = urlparse(url)
        path = parsed.path.rstrip("/")
        host = (parsed.hostname or "").lower()
        q = f"?{parsed.query}" if parsed.query else ""
        return f"{host}{path}{q}"
    except Exception:
        return url.lower().rstrip("/")


def _tokenize(text: str) -> list[str]:
    cleaned = re.sub(r"[^a-z0-9\s]", " ", text.lower())
    return [w for w in cleaned.split() if len(w) >= 2]


def aggregate_and_rank(
    query: str,
    raw_items: list[tuple[RawResult, float]],
) -> list[ResultRow]:
    """Deduplicate raw results by normalized URL and rank with Okapi BM25 + engine agreement."""
    by_key: dict[str, ResultRow] = {}

    for item, trust in raw_items:
        if not item.url:
            continue
        key = normalise_key(item.url)
        existing = by_key.get(key)
        if existing is not None:
            if item.engine_id not in existing.engines:
                existing.engines.append(item.engine_id)
                existing.trust_score += trust
            if existing.title.startswith("http") and not item.title.startswith("http"):
                existing.title = item.title
            if not existing.snippet and item.snippet:
                existing.snippet = item.snippet
            continue

        by_key[key] = ResultRow(
            key=key,
            url=item.url,
            title=item.title or item.url,
            snippet=item.snippet,
            onion=is_onion(item.url),
            engines=[item.engine_id],
            trust_score=trust,
        )

    rows = list(by_key.values())
    if not rows:
        return []

    # Flag obvious mirror/scam patterns
    title_map: dict[str, int] = {}
    for idx, row in enumerate(rows):
        t_lower = row.title.lower()
        if re.search(
            r"\b(official\s+mirror|mirror\s+site|clone\s+of|copy\s+of|scam\s+check)\b",
            t_lower,
        ):
            row.scam_flag = "scam pattern in title"
            continue
        t_key = re.sub(r"[^a-z0-9]", "", t_lower)
        if len(t_key) > 10:
            prev_idx = title_map.get(t_key)
            if prev_idx is not None:
                try:
                    host_a = (urlparse(row.url).hostname or "").lower()
                    host_b = (urlparse(rows[prev_idx].url).hostname or "").lower()
                    if host_a and host_b and host_a != host_b:
                        row.scam_flag = f"mirror of {host_b}"
                except Exception:
                    pass
            else:
                title_map[t_key] = idx

    # Okapi BM25 ranking
    query_terms = _tokenize(query)
    if not query_terms:
        for r in rows:
            r.bm25_score = 0.0
            r.final_score = len(r.engines) * ENGINE_AGREEMENT_WEIGHT + r.trust_score * TRUST_WEIGHT
        rows.sort(key=lambda r: r.final_score, reverse=True)
        return rows

    n_docs = len(rows)
    doc_tokens = [_tokenize(f"{r.title} {r.snippet}") for r in rows]
    doc_lengths = [len(t) for t in doc_tokens]
    avgdl = sum(doc_lengths) / n_docs if n_docs > 0 else 1.0
    if avgdl <= 0:
        avgdl = 1.0

    df: dict[str, int] = {}
    for term in set(query_terms):
        df[term] = sum(1 for tokens in doc_tokens if term in tokens)

    for row, tokens, dl in zip(rows, doc_tokens, doc_lengths):
        bm25 = 0.0
        for term in query_terms:
            tf = tokens.count(term)
            if tf == 0:
                continue
            n_t = df.get(term, 0)
            idf = math.log((n_docs - n_t + 0.5) / (n_t + 0.5) + 1.0)
            tf_comp = (tf * (BM25_K1 + 1.0)) / (tf + BM25_K1 * (1.0 - BM25_B + BM25_B * dl / avgdl))
            bm25 += idf * tf_comp

        row.bm25_score = bm25
        row.final_score = (
            bm25 + len(row.engines) * ENGINE_AGREEMENT_WEIGHT + row.trust_score * TRUST_WEIGHT
        )

    rows.sort(key=lambda r: (r.final_score, len(r.engines)), reverse=True)
    return rows


class TorSearchClient:
    """Executes Ghost multi-engine searches and direct HTTP fetches over Tor SOCKS5h."""

    def __init__(self, socks_port: int, socks_host: str = "127.0.0.1") -> None:
        self.socks_host = socks_host
        self.socks_port = socks_port
        self.engines = load_engines()

    def _make_session(self, isolation_id: str) -> requests.Session:
        """Create an isolated RAM-only requests session with unique SOCKS5 auth."""
        session = requests.Session()
        session.trust_env = False
        proxy_url = f"socks5h://{isolation_id}:{isolation_id}@{self.socks_host}:{self.socks_port}"
        session.proxies = {"http": proxy_url, "https": proxy_url}
        session.headers.update(
            {
                "User-Agent": TOR_BROWSER_UA,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5",
                "DNT": "1",
                "Upgrade-Insecure-Requests": "1",
            }
        )
        return session

    @staticmethod
    def _assert_onion_url(url: str) -> None:
        scheme = urlparse(url).scheme.lower()
        if scheme not in ("http", "https") or not is_onion(url):
            raise ValueError(f"Blocked non-.onion URL in Tor-only mode: {url[:80]}")

    @staticmethod
    def _assert_http_url(url: str, onion_only: bool = False) -> None:
        scheme = urlparse(url).scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError(f"Unsupported URL scheme (must be http or https): {url[:80]}")
        if onion_only and not is_onion(url):
            raise ValueError(f"Blocked non-.onion URL in onion-only mode: {url[:80]}")

    def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Optional[dict[str, str]] = None,
        body: Optional[str] = None,
        timeout_sec: float = 45.0,
        onion_only: bool = False,
        max_chars: int = 40000,
    ) -> TorFetchResult:
        """Fetch an HTTP/HTTPS URL directly over Tor SOCKS5h without a browser."""
        self._assert_http_url(url, onion_only=onion_only)
        isolation_id = f"fetch-{uuid.uuid4().hex[:12]}"
        session = self._make_session(isolation_id)
        t0 = time.monotonic()
        try:
            req_headers = dict(headers) if headers else {}
            resp = session.request(
                method=method.upper(),
                url=url,
                headers=req_headers,
                data=body,
                timeout=timeout_sec,
                allow_redirects=True,
            )
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            if onion_only and not is_onion(resp.url):
                raise ValueError(f"Redirected to non-.onion URL in onion-only mode: {resp.url[:80]}")

            ctype = resp.headers.get("Content-Type", "")
            raw_text = resp.text or ""
            title = ""
            clean_text = raw_text

            if "html" in ctype.lower() or raw_text.lstrip().startswith("<"):
                soup = BeautifulSoup(raw_text, "html.parser")
                if soup.title and soup.title.string:
                    title = soup.title.string.strip()
                for tag in soup(["script", "style", "noscript"]):
                    tag.decompose()
                clean_text = re.sub(r"\n{3,}", "\n\n", soup.get_text("\n", strip=True))

            return TorFetchResult(
                url=url,
                final_url=resp.url,
                status_code=resp.status_code,
                content_type=ctype,
                elapsed_ms=elapsed_ms,
                title=title,
                text=clean_text[:max_chars],
                raw_html=raw_text[:max_chars],
            )
        finally:
            session.cookies.clear()
            session.close()

    def _prepare_search_url(
        self,
        engine: dict,
        session: requests.Session,
        q: str,
        page: int,
        timeout_sec: float,
    ) -> str:
        base = str(engine["baseUrl"])
        template = engine.get("pagedUrl") if page > 1 and engine.get("pagedUrl") else engine["searchUrl"]
        search_url = render_url(template, base, q, page)
        fallback_template = engine.get("fallbackUrl")
        fallback_url = render_url(fallback_template, base, q, page) if fallback_template else search_url

        prep = engine.get("prepare")
        if not prep:
            return search_url

        prep_type = prep.get("type")
        page_tmpl = prep.get("page", "{base}/")
        page_url = search_url if page_tmpl == "{searchUrl}" else render_url(page_tmpl, base, q, page)
        self._assert_onion_url(page_url)

        if prep_type == "hidden_input":
            try:
                resp = session.get(page_url, timeout=timeout_sec)
                if resp.ok:
                    m = re.search(
                        r'<input\s+type=["\']hidden["\']\s+name=["\']([a-f0-9]+)["\']\s+value=["\']([a-f0-9]+)["\']',
                        resp.text,
                        re.IGNORECASE,
                    )
                    if m:
                        sep = "&" if "?" in fallback_url else "?"
                        return f"{fallback_url}{sep}{m.group(1)}={m.group(2)}"
            except Exception:
                pass
            return fallback_url

        if prep_type == "form_introspect":
            try:
                resp = session.get(page_url, timeout=timeout_sec)
                if resp.ok:
                    html = resp.text
                    for form_m in re.finditer(r"<form[^>]*>", html, re.IGNORECASE):
                        form_tag = form_m.group(0)
                        start = form_m.start()
                        end = html.find("</form>", start)
                        form_html = html[start : end + 7 if end > 0 else start + 2000]
                        action_m = re.search(r'action=["\']([^"\']*)["\']', form_tag, re.IGNORECASE)
                        action = action_m.group(1) if action_m else "/"
                        params: dict[str, str] = {}
                        for inp_m in re.finditer(
                            r'<input[^>]*name=["\']([^"\']*)["\'][^>]*>',
                            form_html,
                            re.IGNORECASE,
                        ):
                            name = inp_m.group(1)
                            if not name:
                                continue
                            val_m = re.search(r'value=["\']([^"\']*)["\']', inp_m.group(0), re.IGNORECASE)
                            val = val_m.group(1) if val_m else ""
                            if re.match(r"^(q|query|search|term|s)$", name, re.IGNORECASE):
                                params[name] = q
                            elif val:
                                params[name] = val
                        target = urljoin(base + "/", action) if not action.startswith("http") else action
                        self._assert_onion_url(target)
                        sep = "&" if "?" in target else "?"
                        return f"{target}{sep}{urlencode(params)}"
            except Exception:
                pass
            return fallback_url

        if prep_type == "math_captcha":
            math_pattern = prep.get("mathRe") or r"(\d{1,6})\s{0,8}\+\s{0,8}(\d{1,6})"
            try:
                resp = session.get(page_url, timeout=timeout_sec)
                if resp.ok:
                    m = re.search(math_pattern, resp.text[:16384], re.IGNORECASE)
                    if m:
                        answer = int(m.group(1)) + int(m.group(2))
                        body_tmpl = prep.get("body", "captcha_answer={answer}")
                        body = body_tmpl.replace("{answer}", str(answer))
                        post_tmpl = prep.get("postUrl")
                        post_url = (
                            search_url
                            if not post_tmpl or post_tmpl == "{searchUrl}"
                            else render_url(post_tmpl, base, q, page)
                        )
                        self._assert_onion_url(post_url)
                        session.post(
                            post_url,
                            data=body,
                            headers={"Content-Type": "application/x-www-form-urlencoded"},
                            timeout=timeout_sec,
                        )
            except Exception:
                pass
            return search_url

        return search_url

    def _search_one_engine(
        self,
        engine: dict,
        query: str,
        search_nonce: str,
        page: int = 1,
    ) -> tuple[list[tuple[RawResult, float]], EngineReport]:
        engine_id = str(engine["id"])
        engine_name = str(engine["name"])
        trust = float(engine.get("trust", 1.0))
        timeout_sec = max(15.0, float(engine.get("connectTimeoutMs", 30000)) / 1000.0)
        adapted_q = adapt_query(query, engine.get("queryContract"))

        t0 = time.monotonic()
        isolation_id = f"{search_nonce}-{engine_id}"
        session = self._make_session(isolation_id)

        try:
            target_url = self._prepare_search_url(engine, session, adapted_q, page, timeout_sec)
            self._assert_onion_url(target_url)

            resp = session.get(target_url, timeout=timeout_sec)
            elapsed_ms = int((time.monotonic() - t0) * 1000)

            if not resp.ok:
                return [], EngineReport(
                    engine_id=engine_id,
                    engine_name=engine_name,
                    status="error",
                    elapsed_ms=elapsed_ms,
                    error=f"HTTP {resp.status_code}",
                )

            html = resp.text
            if looks_like_captcha(html):
                return [], EngineReport(
                    engine_id=engine_id,
                    engine_name=engine_name,
                    status="captcha",
                    elapsed_ms=elapsed_ms,
                    error="Captcha challenge",
                )

            parsed = parse_engine_html(engine, html)
            status = "ok" if parsed else "empty"
            return [(item, trust) for item in parsed], EngineReport(
                engine_id=engine_id,
                engine_name=engine_name,
                status=status,
                count=len(parsed),
                elapsed_ms=elapsed_ms,
            )
        except Exception as exc:
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            return [], EngineReport(
                engine_id=engine_id,
                engine_name=engine_name,
                status="error",
                elapsed_ms=elapsed_ms,
                error=str(exc)[:140],
            )
        finally:
            session.cookies.clear()
            session.close()

    def search(
        self,
        query: str,
        engine_ids: Optional[list[str]] = None,
        page: int = 1,
        on_engine_done: Optional[Callable[[EngineReport], None]] = None,
    ) -> tuple[list[ResultRow], list[EngineReport]]:
        """Fan out query across all selected Ghost engines in parallel over Tor."""
        selected = (
            [e for e in self.engines if e["id"] in set(engine_ids)]
            if engine_ids
            else list(self.engines)
        )
        if not selected or not query.strip():
            return [], []

        search_nonce = uuid.uuid4().hex[:16]
        all_raw: list[tuple[RawResult, float]] = []
        reports: list[EngineReport] = []

        max_workers = min(len(selected), 13)
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {
                pool.submit(self._search_one_engine, eng, query, search_nonce, page): eng
                for eng in selected
            }
            for fut in as_completed(futures):
                raw_items, report = fut.result()
                all_raw.extend(raw_items)
                reports.append(report)
                if on_engine_done:
                    on_engine_done(report)

        rows = aggregate_and_rank(query, all_raw)
        return rows, reports
