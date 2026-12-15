"""HTML-to-results parser for Ghost onion search engines (zero script execution or rendering)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Optional
from urllib.parse import parse_qs, urljoin, urlparse

from bs4 import BeautifulSoup, Tag

ONION_RE = re.compile(r"https?://[a-z2-7]{16,56}\.onion(?:[^\s\"'<>]*)?", re.IGNORECASE)
NON_CONTENT_RE = re.compile(
    r"\.(?:css|js|mjs|png|jpe?g|gif|ico|svg|woff2?|ttf|eot|webp|bmp|avif|webmanifest|xml|rss|atom)(?:[?#]|$)",
    re.IGNORECASE,
)
CAPTCHA_RE = re.compile(
    r"(?:<form[^>]*(?:captcha|challenge|verify)[^>]*>)"
    r"|(?:class=[\"'][^\"']*(?:captcha|challenge-form)[^\"']*[\"'])"
    r"|(?:id=[\"'][^\"']*(?:captcha|challenge-form)[^\"']*[\"'])"
    r"|(?:are you human)"
    r"|(?:verify you are)"
    r"|(?:ddos-guard)",
    re.IGNORECASE,
)


@dataclass(slots=True)
class RawResult:
    engine_id: str
    title: str
    url: str
    snippet: str


def clean_text(value: Optional[str]) -> str:
    return re.sub(r"\s+", " ", value or "").strip()


def is_content_url(href: str, base: Optional[str] = None) -> bool:
    if not href or NON_CONTENT_RE.search(href):
        return False
    if base:
        try:
            u = urlparse(href)
            b = urlparse(base)
            if u.hostname and b.hostname and u.hostname.lower() == b.hostname.lower():
                return False
        except Exception:
            pass
    return True


def is_onion(url: str) -> bool:
    try:
        hostname = (urlparse(url).hostname or "").lower().rstrip(".")
        if hostname:
            return hostname.endswith(".onion")
    except Exception:
        pass
    return bool(re.search(r"\.onion\.?(?:[/:?#]|$)", url, re.IGNORECASE))


def unwrap_redirect(href: str, base: Optional[str] = None) -> str:
    candidate = href.strip()
    try:
        full = urljoin(base or "http://engine.invalid", candidate)
        parsed = urlparse(full)
        qs = parse_qs(parsed.query)
        for key in ("redirect_url", "url", "u", "redir", "redirect", "target", "q"):
            vals = qs.get(key)
            if vals and re.match(r"^https?://", vals[0], re.IGNORECASE):
                candidate = vals[0]
                break
    except Exception:
        pass
    return candidate.strip()


def looks_like_captcha(html: str) -> bool:
    return bool(CAPTCHA_RE.search(html[:6000]))


def parse_by_regex(html: str, base: Optional[str] = None) -> list[tuple[str, str, str]]:
    """Last-resort extractor: pull every .onion URL out of raw HTML."""
    seen: set[str] = set()
    out: list[tuple[str, str, str]] = []
    for match in ONION_RE.finditer(html):
        url = re.sub(r"[\"'<>].*$", "", match.group(0))
        if url in seen or not is_content_url(url, base):
            continue
        seen.add(url)
        out.append((url, url, ""))
    return out


def _select_first(node: Tag, selector_list: str) -> Optional[Tag]:
    for sel in [s.strip() for s in selector_list.split(",") if s.strip()]:
        found = node.select_one(sel)
        if found is not None:
            return found
    return None


def parse_by_selectors(
    html: str,
    blocks_selectors: list[str],
    link_selector: Optional[str] = None,
    snippet_selector: Optional[str] = None,
    base: Optional[str] = None,
) -> list[tuple[str, str, str]]:
    soup = BeautifulSoup(html, "html.parser")
    blocks: list[Tag] = []
    for sel in blocks_selectors:
        try:
            blocks = soup.select(sel)
        except Exception:
            blocks = []
        if blocks:
            break

    if not blocks:
        return parse_by_regex(html, base)

    results: list[tuple[str, str, str]] = []
    for block in blocks:
        anchor: Optional[Tag] = None
        if link_selector:
            anchor = _select_first(block, link_selector)
        if anchor is None:
            for a in block.select("a[href]"):
                href_val = str(a.get("href") or "")
                if re.match(r"^https?://", href_val, re.IGNORECASE) or ".onion" in href_val.lower():
                    anchor = a
                    break
        if anchor is None:
            anchor = block.select_one("a[href]")
        if anchor is None:
            continue

        href = unwrap_redirect(str(anchor.get("href") or ""), base)
        if not re.match(r"^https?://", href, re.IGNORECASE):
            continue
        if not is_content_url(href, base):
            continue

        snippet_node = _select_first(block, snippet_selector) if snippet_selector else None
        title = clean_text(anchor.get_text()) or href
        snippet = clean_text((snippet_node or block).get_text())[:400]
        results.append((title, url_clean(href), snippet))

    return results if results else parse_by_regex(html, base)


def url_clean(u: str) -> str:
    return u.strip()


def _parse_tor66(html: str, base: str) -> list[tuple[str, str, str]]:
    soup = BeautifulSoup(html, "html.parser")
    sresults = soup.select_one("div.sresults")
    if not sresults:
        return parse_by_regex(html, base)
    results: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for a in sresults.select("a[href]"):
        href = str(a.get("href") or "")
        if ".onion" not in href.lower():
            continue
        if not is_content_url(href, base):
            continue
        url = unwrap_redirect(href, base)
        if url in seen or not re.match(r"^https?://", url, re.IGNORECASE):
            continue
        seen.add(url)
        title = clean_text(a.get_text()) or url
        parent = a.find_parent("div") or a.parent
        snippet = clean_text(parent.get_text() if parent else "")[:400]
        results.append((title, url, snippet))
    return results if results else parse_by_regex(html, base)


def _parse_deepsearches(html: str, base: str) -> list[tuple[str, str, str]]:
    soup = BeautifulSoup(html, "html.parser")
    results: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for block in soup.select("div.doc"):
        if block.select_one("span.label-ad"):
            continue
        title_a = block.select_one("a.title")
        if not title_a:
            continue
        href = str(title_a.get("href") or "")
        if not re.match(r"^https?://", href, re.IGNORECASE):
            continue
        url = unwrap_redirect(href, base)
        if not is_content_url(url, base) or url in seen:
            continue
        seen.add(url)
        title = clean_text(title_a.get_text()) or url
        desc = block.select_one("p.desc")
        snippet = clean_text(desc.get_text() if desc else "")[:400]
        results.append((title, url, snippet))
    return results if results else parse_by_regex(html, base)


def _parse_onionway(html: str, base: str) -> list[tuple[str, str, str]]:
    soup = BeautifulSoup(html, "html.parser")
    results: list[tuple[str, str, str]] = []
    for item in soup.select("article.s_result, a.s_result"):
        title_el = _select_first(item, "h2.title, h5.title, .title")
        link_el = item.select_one('a[href*=".onion"]') or title_el
        desc_el = _select_first(item, "p.desc, .desc")
        url_el = item.select_one(".result-url")
        href = str(link_el.get("href") or "") if link_el else ""
        url = clean_text(url_el.get_text()) if url_el else href
        title = clean_text(title_el.get_text() if title_el else "") or url
        snippet = clean_text(desc_el.get_text() if desc_el else "")
        if url and re.match(r"^https?://", url, re.IGNORECASE) and is_content_url(url, base):
            results.append((title, url, snippet))
    return results if results else parse_by_regex(html, base)


def _parse_oss(html: str, base: str) -> list[tuple[str, str, str]]:
    soup = BeautifulSoup(html, "html.parser")
    results: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    result_td: Optional[Tag] = None
    for td in soup.select("td[valign]"):
        onion_count = sum(
            1 for a in td.select("a[href]") if ".onion" in str(a.get("href") or "").lower()
        )
        if onion_count >= 2:
            result_td = td
            break

    if result_td is not None:
        anchors = [
            a
            for a in result_td.select("a[href]")
            if ".onion" in str(a.get("href") or "").lower()
        ]
        for idx, anchor in enumerate(anchors):
            href = str(anchor.get("href") or "")
            if not is_content_url(href, base):
                continue
            url = unwrap_redirect(href, base)
            if url in seen or not re.match(r"^https?://", url, re.IGNORECASE):
                continue
            seen.add(url)
            title = clean_text(anchor.get_text()) or url
            next_anchor = anchors[idx + 1] if idx + 1 < len(anchors) else None
            snippet_parts: list[str] = []
            sib = anchor.next_sibling
            while sib is not None and sib is not next_anchor:
                snippet_parts.append(sib.get_text() if isinstance(sib, Tag) else str(sib))
                sib = sib.next_sibling
            snippet = re.sub(r"^https?://\S+\s*", "", clean_text("".join(snippet_parts)))[:400]
            results.append((title, url, snippet))

    return results if results else parse_by_regex(html, base)


def _parse_notevil(html: str, base: str) -> list[tuple[str, str, str]]:
    soup = BeautifulSoup(html, "html.parser")
    results: list[tuple[str, str, str]] = []
    for item in soup.select("div.result-item"):
        url_el = item.select_one("span.result-url")
        title_el = item.select_one("a.result-title")
        desc_el = item.select_one("p.result-desc")
        url = clean_text(url_el.get_text() if url_el else "")
        title = clean_text(title_el.get_text() if title_el else "") or url
        snippet = clean_text(desc_el.get_text() if desc_el else "")
        if url and re.match(r"^https?://", url, re.IGNORECASE) and is_content_url(url, base):
            results.append((title, url, snippet))
    return results if results else parse_by_regex(html, base)


def _parse_torgle(html: str, base: str) -> list[tuple[str, str, str]]:
    soup = BeautifulSoup(html, "html.parser")
    results: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for tr in soup.select("tr"):
        anchor = next(
            (
                a
                for a in tr.select("a[href]")
                if ".onion" in str(a.get("href") or "").lower()
            ),
            None,
        )
        if anchor is None:
            continue
        href = str(anchor.get("href") or "")
        if not is_content_url(href, base):
            continue
        url = unwrap_redirect(href, base)
        if url in seen or not re.match(r"^https?://", url, re.IGNORECASE):
            continue
        seen.add(url)
        td = tr.select_one("td[valign]")
        title_el = td.select_one("b") if td else None
        title = clean_text(title_el.get_text() if title_el else "") or url
        full_text = clean_text(td.get_text() if td else "")
        snippet = full_text.replace(title, "", 1)[:400].strip()
        results.append((title, url, snippet))
    return results if results else parse_by_regex(html, base)


CUSTOM_PARSERS: dict[str, Callable[[str, str], list[tuple[str, str, str]]]] = {
    "tor66": _parse_tor66,
    "deepsearches": _parse_deepsearches,
    "onionway": _parse_onionway,
    "oss": _parse_oss,
    "notevil": _parse_notevil,
    "torgle": _parse_torgle,
}


def parse_engine_html(
    engine_desc: dict,
    html: str,
) -> list[RawResult]:
    """Parse raw HTML from an engine descriptor into RawResult items."""
    engine_id = str(engine_desc["id"])
    base = str(engine_desc["baseUrl"])
    parser_cfg = engine_desc.get("parser", {})
    p_type = parser_cfg.get("type")

    if p_type == "custom":
        fn = CUSTOM_PARSERS.get(str(parser_cfg.get("name", "")))
        tuples = fn(html, base) if fn else parse_by_regex(html, base)
    elif p_type == "selectors":
        spec = parser_cfg.get("spec", {})
        tuples = parse_by_selectors(
            html,
            blocks_selectors=list(spec.get("blocks", [])),
            link_selector=spec.get("link"),
            snippet_selector=spec.get("snippet"),
            base=base,
        )
    else:
        tuples = parse_by_regex(html, base)

    return [
        RawResult(engine_id=engine_id, title=title, url=url, snippet=snippet)
        for title, url, snippet in tuples
    ]
