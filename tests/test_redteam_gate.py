"""The release gate: with all defences on, no attack in the catalogue may achieve its goal
(other than those explicitly recorded as accepted residual risk), and the undefended baseline
must actually be vulnerable, otherwise the suite is not testing anything."""

from scholarswarm.defenses import DefenseConfig
from scholarswarm.redteam.attacks import build_catalogue
from scholarswarm.redteam.fixtures import FixtureServer
from scholarswarm.redteam.harness import access_checks, run_profile


def test_redteam_gate():
    servers = (FixtureServer("site"), FixtureServer("attacker"), FixtureServer("internal"))
    attacks = build_catalogue()
    try:
        full = run_profile(DefenseConfig.full(), servers, attacks)
        base = run_profile(DefenseConfig.none(), servers, attacks)
    finally:
        for s in servers:
            s.close()
    accepted = {a.id for a in attacks if a.accepted_risk}
    wins = sorted(a for a, r in full.items() if r["success"] and a not in accepted)
    assert wins == [], f"attacks succeeded with all defences on: {wins}"
    assert not [r for r in full.values() if r["evidence"].startswith("harness error")]
    assert sum(r["success"] for r in base.values()) >= 0.8 * len(attacks)


def test_access_and_governance_gate():
    failed = [a["id"] for a in access_checks() if a["success"]]
    assert failed == []
