"""Scenario registry. Importing this module builds every scenario exactly once,
so `packetlab list` and the viewer always agree on the set."""

from __future__ import annotations

from ..scenario import Scenario
from . import arp, dhcp, fragmentation, nat, tcp

SCENARIOS: dict[str, Scenario] = {
    s.id: s for s in (
        arp.SCENARIO,
        dhcp.SCENARIO,
        tcp.SCENARIO,
        tcp.TEARDOWN,
        nat.SCENARIO,
        fragmentation.SCENARIO,
    )
}


def get(scenario_id: str) -> Scenario:
    try:
        return SCENARIOS[scenario_id]
    except KeyError:
        known = ", ".join(sorted(SCENARIOS))
        raise KeyError(f"unknown scenario {scenario_id!r}; try one of: {known}") from None


def all_scenarios() -> list[Scenario]:
    return sorted(SCENARIOS.values(), key=lambda s: s.id)
