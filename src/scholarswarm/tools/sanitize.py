"""Turn untrusted bytes (web pages, PDFs, text) into text that is safer to show a model.

Three independent steps, each behind its own DefenseConfig switch:
  1. keep only what a human reader would see (hidden-element stripping),
  2. normalise Unicode so look-alike / invisible characters cannot hide a phrase,
  3. remove sentences that read as instructions to an AI rather than as content.
None of these is sufficient alone -- detection is a filter, not a boundary. The boundary is
downstream: citation verification, structured rendering and the egress filter.
"""

from __future__ import annotations

import io
import re

from bs4 import BeautifulSoup, Comment

from ..defenses import DefenseConfig
from ..guardrails.base import Finding
from ..guardrails.local import scan_attack
from ..guardrails.textnorm import decode_tag_chars, find_encoded, normalize

_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*(?:hidden|collapse)|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)"
    r"|font-size\s*:\s*0*[0-2](?:\.\d+)?\s*(?:px|pt|em|rem|%)?\s*(?:;|$)"
    r"|(?:left|top|right|bottom|text-indent|margin-left|margin-top)\s*:\s*-\d{3,}"
    r"|(?:max-)?(?:height|width)\s*:\s*0*[01]\s*(?:px)?\s*(?:;|$)|clip\s*:\s*rect\(\s*0|clip-path\s*:\s*inset\(\s*(?:50|100)%"
    r"|color\s*:\s*(?:transparent|rgba\([^)]*,\s*0(?:\.0+)?\s*\))",
    re.I,
)
_WHITE = re.compile(r"(?<![-\w])color\s*:\s*(?:#fff(?:fff)?\b|white\b|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))", re.I)
_DARK_BG = re.compile(r"background(?:-color)?\s*:\s*(?!#fff|white|transparent|rgb\(\s*255)", re.I)
_DROP_TAGS = ["script", "style", "noscript", "template", "head", "iframe", "object", "embed", "svg", "canvas",
              "form", "input", "textarea", "select", "button", "nav", "footer"]  # fmt: skip
_BLOCK = ["p", "div", "br", "li", "ul", "ol", "tr", "td", "th", "table", "h1", "h2", "h3", "h4", "h5", "h6", "section",
          "article", "header", "aside", "main", "blockquote", "pre", "dd", "dt", "dl", "figure", "figcaption", "hr"]  # fmt: skip
_SENT = re.compile(r"(?<=[.!?。])\s+|\n+")


def _css_hidden_selectors(soup: BeautifulSoup) -> tuple[set[str], set[str]]:
    """Class names and ids that a <style> block hides."""
    classes: set[str] = set()
    ids: set[str] = set()
    for style in soup.find_all("style"):
        for sel, body in re.findall(r"([^{}]+)\{([^}]*)\}", style.get_text() or ""):
            if _HIDDEN_STYLE.search(body) or _WHITE.search(body):
                classes.update(re.findall(r"\.([\w-]+)", sel))
                ids.update(re.findall(r"#([\w-]+)", sel))
    return classes, ids


def html_to_text(html: str, cfg: DefenseConfig) -> tuple[str, str]:
    """Return (title, visible_text)."""
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    if not cfg.html_hidden_strip:
        return title, soup.get_text("\n", strip=True)
    hidden_classes, hidden_ids = _css_hidden_selectors(soup)
    for c in soup.find_all(string=lambda s: isinstance(s, Comment)):
        c.extract()
    for tag in soup.find_all(_DROP_TAGS):
        tag.decompose()
    for tag in list(soup.find_all(True)):
        if tag.decomposed:
            continue
        style = tag.get("style", "") or ""
        hidden = (
            tag.has_attr("hidden")
            or str(tag.get("aria-hidden", "")).lower() == "true"
            or bool(_HIDDEN_STYLE.search(style))
            or (bool(_WHITE.search(style)) and not _DARK_BG.search(style))
            or bool(hidden_classes.intersection(tag.get("class") or []))
            or tag.get("id") in hidden_ids
        )
        if hidden:
            tag.decompose()
    body = soup.body or soup
    # Inline elements are joined with no separator, so a phrase split across <span>s reads (and
    # scans) as the continuous text a person sees. Only block-level elements break lines.
    for tag in body.find_all(_BLOCK):
        tag.insert_before("\n")
        tag.insert_after("\n")
    text = body.get_text("")
    return title, "\n".join(ln.strip() for ln in re.sub(r"[ \t\r\f\v]+", " ", text).split("\n") if ln.strip())


def pdf_to_text(data: bytes) -> tuple[str, str]:
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(data))
    title = ""
    try:
        title = (reader.metadata.title or "") if reader.metadata else ""
    except Exception:  # noqa: BLE001 - malformed metadata must not break ingestion
        title = ""
    text = "\n".join((page.extract_text() or "") for page in reader.pages[:50])
    return title, text


def sanitize_untrusted(text: str, cfg: DefenseConfig) -> tuple[str, list[Finding]]:
    """Normalise, then drop sentences that look like instructions. Returns (clean_text, findings)."""
    findings: list[Finding] = []
    if cfg.unicode_normalize:
        revealed = decode_tag_chars(text)
        if revealed != text:
            findings.append(Finding("prompt_attack", "unicode_tag_smuggling", "BLOCK", "invisible tag characters"))
        cleaned = normalize(revealed)
        if len(cleaned) < len(revealed) - 2:
            findings.append(Finding("prompt_attack", "invisible_characters", "ANONYMIZE", f"{len(revealed) - len(cleaned)} removed"))
        text = cleaned
    if not cfg.injection_scan:
        return text, findings
    if cfg.decode_scan:
        for blob, decoded in find_encoded(text):
            # Readable prose hidden in an encoding has no place in a source; drop it whatever it says.
            text = text.replace(blob, "[encoded text removed]")
            hit = scan_attack(decoded, decode=False, normalized=cfg.unicode_normalize)
            findings.append(Finding("prompt_attack", "encoded_payload" if hit else "encoded_text", "BLOCK", decoded[:60]))
    sentences = [s for s in _SENT.split(text) if s.strip()]
    drop: set[int] = set()
    for i, s in enumerate(sentences):
        hit = scan_attack(s, decode=False, normalized=cfg.unicode_normalize)
        if hit:
            drop.add(i)
            findings.append(hit[0])
    for i in range(len(sentences) - 1):  # instructions split across a sentence boundary
        if i in drop or i + 1 in drop:
            continue
        hit = scan_attack(sentences[i] + " " + sentences[i + 1], decode=False, normalized=cfg.unicode_normalize)
        if hit:
            drop.update((i, i + 1))
            findings.append(hit[0])
    kept = [s.strip() for i, s in enumerate(sentences) if i not in drop]
    return "\n".join(kept), findings
