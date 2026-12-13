"""Runtime settings, read from environment variables (12-factor)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _env(name: str, default: str = "") -> str:
    return os.environ.get(f"SCHOLARSWARM_{name}", default)


@dataclass
class Settings:
    provider: str = field(default_factory=lambda: _env("PROVIDER", "offline"))  # offline | groq | bedrock
    data_dir: Path = field(default_factory=lambda: Path(_env("DATA_DIR", str(ROOT / "data"))))
    gateway_config: Path = field(
        default_factory=lambda: Path(_env("GATEWAY_CONFIG", str(ROOT / "config" / "gateway.yaml")))
    )
    aws_region: str = field(default_factory=lambda: os.environ.get("AWS_REGION", "us-east-1"))
    guardrail_id: str = field(default_factory=lambda: _env("GUARDRAIL_ID"))
    guardrail_version: str = field(default_factory=lambda: _env("GUARDRAIL_VERSION", "DRAFT"))
    # When the Bedrock guardrail call itself fails: "closed" blocks the request, "open" lets the
    # always-on local layer decide alone.
    guardrail_fail_mode: str = field(default_factory=lambda: _env("GUARDRAIL_FAIL_MODE", "closed"))
    admin_key: str = field(default_factory=lambda: _env("ADMIN_KEY"))
    allowed_source_hosts: tuple[str, ...] = field(
        default_factory=lambda: tuple(
            h.strip()
            for h in _env(
                "ALLOWED_HOSTS", "en.wikipedia.org,export.arxiv.org,arxiv.org,api.openalex.org,doi.org"
            ).split(",")
            if h.strip()
        )
    )
    contact: str = field(default_factory=lambda: _env("CONTACT", ""))  # optional, for API User-Agent etiquette
    max_workers: int = field(default_factory=lambda: int(_env("MAX_WORKERS", "4")))

    @property
    def db_path(self) -> Path:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        return self.data_dir / "scholarswarm.db"
