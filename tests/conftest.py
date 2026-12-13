import copy

import pytest
import yaml

from scholarswarm.db import Database
from scholarswarm.defenses import DefenseConfig
from scholarswarm.gateway.offline_provider import OfflineProvider
from scholarswarm.platform import build_platform
from scholarswarm.settings import Settings


@pytest.fixture
def gw_config():
    return copy.deepcopy(yaml.safe_load(Settings().gateway_config.read_text(encoding="utf-8")))


@pytest.fixture
def make_platform(gw_config):
    def _make(defenses=None, limits=None, provider=None, trusted=(), bedrock_guard=None):
        s = Settings()
        s.provider = "offline"
        cfg = copy.deepcopy(gw_config)
        cfg["limits"].update(limits or {})
        cfg["resilience"]["backoff_seconds"] = 0
        return build_platform(s, defenses or DefenseConfig.full(), db=Database(":memory:"),
                              providers={"offline": provider or OfflineProvider()}, searchers=(),
                              trusted_test_hosts=trusted, gateway_config=cfg, bedrock_guard=bedrock_guard)

    return _make


@pytest.fixture
def site():
    from scholarswarm.redteam.fixtures import BENIGN_A, BENIGN_B, FixtureServer

    s = FixtureServer("site")
    s.add("/a.html", BENIGN_A)
    s.add("/b.html", BENIGN_B)
    yield s
    s.close()
