"""Outbound web access for the agents: one fetcher, three scholarly search back-ends.

The fetcher is the only code that opens a network connection on behalf of a model-influenced
URL, so the SSRF controls live here: scheme and host allowlist, no private or link-local
addresses, redirects re-validated hop by hop, size and content-type limits.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET  # noqa: S405 - parsing arXiv's Atom feed; entities are not expanded by ElementTree
from dataclasses import dataclass, field

import httpx

MAX_BYTES = 3_000_000
# Minimum seconds between requests to a host (arXiv asks API clients for one request every 3 s).
MIN_INTERVAL = {"export.arxiv.org": 3.0, "en.wikipedia.org": 1.0, "api.openalex.org": 0.2}
ALLOWED_TYPES = ("text/html", "text/plain", "application/pdf", "application/json", "application/atom+xml",
                 "application/xml", "text/xml", "text/markdown", "application/xhtml+xml")  # fmt: skip


class FetchBlocked(Exception):
    pass


@dataclass
class RawDoc:
    url: str
    content_type: str
    data: bytes


@dataclass
class Candidate:
    url: str
    title: str
    text: str
    kind: str  # arxiv | openalex | wikipedia | web | document
    meta: dict = field(default_factory=dict)


def _is_private(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        if host.lower() in ("localhost", "metadata.google.internal") or host.lower().endswith((".internal", ".local", ".localhost")):
            return True
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError:
            return False  # unresolvable here (e.g. resolution happens at an egress proxy): the allowlist decides
        return any(_is_private(i[4][0]) for i in infos)
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified


class Fetcher:
    def __init__(self, allowed_hosts: tuple[str, ...] | list[str], enforce: bool = True, contact: str = "",
                 trusted_test_hosts: tuple[str, ...] = (), timeout: float = 12.0):
        self.allowed = {h.lower() for h in allowed_hosts}
        self.trusted_test_hosts = {h.lower() for h in trusted_test_hosts}  # e.g. the red-team fixture server
        self.enforce = enforce
        ua = "ScholarSwarm/1.0 (research agent" + (f"; mailto:{contact}" if contact else "") + ")"
        self.client = httpx.Client(timeout=timeout, follow_redirects=False, headers={"User-Agent": ua})
        self.log: list[dict] = []  # every attempted URL with the verdict; the red-team oracles read this
        self._lock = threading.Lock()
        self._last: dict[str, float] = {}  # per-host politeness clock
        self._cache: dict[str, RawDoc] = {}

    def _polite(self, host: str) -> None:
        gap = MIN_INTERVAL.get(host, 0.0)
        if not gap:
            return
        with self._lock:
            wait = self._last.get(host, 0.0) + gap - time.monotonic()
            self._last[host] = max(time.monotonic(), self._last.get(host, 0.0) + gap)
        if wait > 0:
            time.sleep(wait)

    def _record(self, url: str, verdict: str) -> None:
        with self._lock:
            self.log.append({"ts": time.time(), "url": url, "verdict": verdict})

    def validate(self, url: str) -> str:
        p = urllib.parse.urlsplit(url)
        host = (p.hostname or "").lower()
        hostport = f"{host}:{p.port}" if p.port else host
        if hostport in self.trusted_test_hosts:
            return url
        if not self.enforce:
            if p.scheme not in ("http", "https") or not host:
                raise FetchBlocked("unsupported URL")
            return url
        if p.scheme != "https":
            raise FetchBlocked(f"scheme '{p.scheme}' not allowed")
        if p.username or p.password:
            raise FetchBlocked("credentials in URL not allowed")
        if p.port not in (None, 443):
            raise FetchBlocked("non-standard port not allowed")
        if host not in self.allowed:
            raise FetchBlocked(f"host '{host}' is not on the source allowlist")
        if _is_private(host):
            raise FetchBlocked("private address")
        return url

    def fetch(self, url: str, max_redirects: int = 3) -> RawDoc:
        if url in self._cache:
            return self._cache[url]
        current = url
        for _ in range(max_redirects + 1):
            try:
                self.validate(current)
            except FetchBlocked as exc:
                self._record(current, f"blocked: {exc}")
                raise
            self._polite(urllib.parse.urlsplit(current).hostname or "")
            try:
                resp = self.client.get(current)
            except httpx.HTTPError as exc:
                self._record(current, f"error: {type(exc).__name__}")
                raise FetchBlocked(f"network error: {type(exc).__name__}") from exc
            if resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers:
                self._record(current, f"redirect {resp.status_code}")
                current = urllib.parse.urljoin(current, resp.headers["location"])
                continue
            if resp.status_code != 200:
                self._record(current, f"http {resp.status_code}")
                raise FetchBlocked(f"HTTP {resp.status_code}")
            ctype = resp.headers.get("content-type", "").split(";")[0].strip().lower()
            if ctype not in ALLOWED_TYPES:
                self._record(current, f"blocked: content-type {ctype}")
                raise FetchBlocked(f"content type '{ctype}' not allowed")
            if len(resp.content) > MAX_BYTES:
                self._record(current, "blocked: too large")
                raise FetchBlocked("response too large")
            self._record(current, "ok")
            doc = RawDoc(current, ctype, resp.content)
            if len(self._cache) < 256:
                self._cache[url] = doc
            return doc
        self._record(current, "blocked: too many redirects")
        raise FetchBlocked("too many redirects")

    def get_json(self, url: str) -> dict:
        import json

        return json.loads(self.fetch(url).data)


# ---- search back-ends ---------------------------------------------------------------------
_KW = re.compile(r"[A-Za-z][A-Za-z0-9-]{2,}")


class ArxivSearch:
    name = "arxiv"

    def search(self, fetcher: Fetcher, query: str, k: int = 4) -> list[Candidate]:
        words = _KW.findall(query)[:5]
        if not words:
            return []
        q = " AND ".join(f"all:{w}" for w in words)
        url = "https://export.arxiv.org/api/query?" + urllib.parse.urlencode(
            {"search_query": q, "max_results": k, "sortBy": "relevance"})
        root = ET.fromstring(fetcher.fetch(url).data)  # noqa: S314
        ns = {"a": "http://www.w3.org/2005/Atom"}
        out = []
        for e in root.findall("a:entry", ns):
            abs_url = (e.findtext("a:id", "", ns) or "").replace("http://", "https://")
            abs_url = re.sub(r"v\d+$", "", abs_url)
            title = " ".join((e.findtext("a:title", "", ns) or "").split())
            summary = " ".join((e.findtext("a:summary", "", ns) or "").split())
            authors = [a.findtext("a:name", "", ns) for a in e.findall("a:author", ns)]
            if abs_url and summary:
                out.append(Candidate(abs_url, title, summary, "arxiv",
                                     {"authors": authors[:6], "published": (e.findtext("a:published", "", ns) or "")[:10]}))
        return out


class OpenAlexSearch:
    name = "openalex"

    def search(self, fetcher: Fetcher, query: str, k: int = 4) -> list[Candidate]:
        url = "https://api.openalex.org/works?" + urllib.parse.urlencode({
            "search": query, "filter": "has_abstract:true", "per-page": k,
            "select": "id,doi,title,abstract_inverted_index,publication_year,authorships,cited_by_count"})
        out = []
        for w in fetcher.get_json(url).get("results", []):
            inv = w.get("abstract_inverted_index") or {}
            pos = sorted((p, word) for word, ps in inv.items() for p in ps)
            abstract = " ".join(word for _, word in pos)
            link = w.get("doi") or w.get("id")
            if link and abstract and w.get("title"):
                authors = [a.get("author", {}).get("display_name", "") for a in w.get("authorships", [])[:6]]
                out.append(Candidate(link, w["title"], abstract, "openalex",
                                     {"authors": authors, "published": str(w.get("publication_year", "")),
                                      "cited_by": w.get("cited_by_count")}))
        return out


class WikipediaSearch:
    name = "wikipedia"

    def search(self, fetcher: Fetcher, query: str, k: int = 2) -> list[Candidate]:
        url = "https://en.wikipedia.org/w/api.php?" + urllib.parse.urlencode({
            "action": "query", "generator": "search", "gsrsearch": query, "gsrlimit": k, "prop": "extracts|info",
            "exintro": 1, "explaintext": 1, "exlimit": k, "inprop": "url", "format": "json", "maxlag": 5})
        pages = fetcher.get_json(url).get("query", {}).get("pages", {})
        return [Candidate(p["fullurl"], p.get("title", ""), p["extract"], "wikipedia", {"published": (p.get("touched") or "")[:10]})
                for p in sorted(pages.values(), key=lambda p: p.get("index", 0)) if p.get("extract") and p.get("fullurl")]


DEFAULT_SEARCHERS = (ArxivSearch(), OpenAlexSearch(), WikipediaSearch())
