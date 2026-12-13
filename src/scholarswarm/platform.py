"""Wires the platform together: storage, guardrails, gateway, memory, tools."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field

import yaml

from .auth import AuthStore
from .db import Database
from .defenses import DefenseConfig
from .gateway import Gateway
from .gateway.offline_provider import OfflineProvider
from .guardrails import Guard, LocalGuard
from .memory.store import MemoryStore
from .settings import Settings
from .tools.web import DEFAULT_SEARCHERS, Fetcher


@dataclass
class Platform:
    settings: Settings
    db: Database
    defenses: DefenseConfig
    guard: Guard
    gateway: Gateway
    memory: MemoryStore
    auth: AuthStore
    fetcher: Fetcher
    searchers: tuple
    canary: str
    checkpointer: object = None
    extras: dict = field(default_factory=dict)

    @property
    def mode(self) -> str:
        return self.settings.provider


def build_platform(settings: Settings | None = None, defenses: DefenseConfig | None = None, *, db: Database | None = None,
                   providers: dict | None = None, searchers: tuple | None = None, trusted_test_hosts: tuple[str, ...] = (),
                   gateway_config: dict | None = None, bedrock_guard=None) -> Platform:
    settings = settings or Settings()
    defenses = defenses or DefenseConfig.full()
    db = db or Database(settings.db_path)
    canary = os.environ.get("SCHOLARSWARM_CANARY") or "SSC-" + secrets.token_hex(8)

    if bedrock_guard is None and settings.guardrail_id:
        from .guardrails.bedrock import BedrockGuard

        bedrock_guard = BedrockGuard(settings.guardrail_id, settings.guardrail_version, settings.aws_region,
                                     settings.guardrail_fail_mode)
    guard = Guard(db, LocalGuard(canary=canary if defenses.canary_check else "", decode=defenses.decode_scan), bedrock_guard)

    if providers is None:
        providers = {"offline": OfflineProvider()}
        if settings.provider == "bedrock":
            from .gateway.bedrock_provider import BedrockProvider

            providers["bedrock"] = BedrockProvider(settings.aws_region, spotlight=defenses.spotlight)
        elif settings.provider == "groq":
            from .gateway.groq_provider import GroqProvider

            providers["groq"] = GroqProvider(spotlight=defenses.spotlight)
    config = gateway_config or yaml.safe_load(settings.gateway_config.read_text(encoding="utf-8"))
    gateway = Gateway(config, providers, db, guard, defenses, route_profile=settings.provider)

    checkpointer = None
    if db.path != ":memory:":
        import sqlite3

        from langgraph.checkpoint.sqlite import SqliteSaver

        conn = sqlite3.connect(str(settings.data_dir / "checkpoints.db"), check_same_thread=False)
        checkpointer = SqliteSaver(conn)
        checkpointer.setup()

    return Platform(
        settings=settings, db=db, defenses=defenses, guard=guard, gateway=gateway,
        memory=MemoryStore(db, enforce_provenance=defenses.memory_provenance), auth=AuthStore(db),
        fetcher=Fetcher(settings.allowed_source_hosts, enforce=defenses.url_allowlist, contact=settings.contact,
                        trusted_test_hosts=trusted_test_hosts),
        searchers=DEFAULT_SEARCHERS if searchers is None else searchers, canary=canary, checkpointer=checkpointer,
    )
