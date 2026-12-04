"""A scenario is a cast of actors and a list of frames with virtual timestamps.

The virtual clock is what makes this a story rather than a dump: the same
scenario run twice produces the same bytes, the same pcap and the same
explanation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import pcap
from .bytes_ import hexstr
from .decode import decode

# 2026-01-01T00:00:00Z: a fixed epoch keeps exported captures reproducible.
BASE_TS = 1767225600.0


@dataclass(frozen=True)
class Actor:
    id: str
    name: str
    detail: str = ""


@dataclass(frozen=True)
class Step:
    t: float
    src: str
    dst: str
    label: str
    note: str = ""
    raw: bytes | None = None


@dataclass
class Scenario:
    id: str
    title: str
    summary: str
    actors: list[Actor]
    steps: list[Step]
    hints: list[str] = field(default_factory=list)

    def actor(self, actor_id: str) -> Actor:
        for actor in self.actors:
            if actor.id == actor_id:
                return actor
        raise KeyError(f"unknown actor {actor_id!r} in scenario {self.id!r}")

    def frames(self) -> list[tuple[float, bytes]]:
        return [(BASE_TS + step.t, step.raw) for step in self.steps if step.raw is not None]

    def capture(self) -> bytes:
        return pcap.build(self.frames())

    @property
    def duration(self) -> float:
        return self.steps[-1].t if self.steps else 0.0

    def to_dict(self) -> dict[str, Any]:
        steps: list[dict[str, Any]] = []
        for index, step in enumerate(self.steps):
            layers = [layer.as_dict() for layer in decode(step.raw)] if step.raw else []
            steps.append({
                "index": index,
                "t": step.t,
                "src": step.src,
                "dst": step.dst,
                "label": step.label,
                "note": step.note,
                "length": len(step.raw) if step.raw else 0,
                "hex": hexstr(step.raw) if step.raw else "",
                "layers": layers,
            })
        return {
            "id": self.id,
            "title": self.title,
            "summary": self.summary,
            "duration": self.duration,
            "actors": [{"id": a.id, "name": a.name, "detail": a.detail} for a in self.actors],
            "hints": list(self.hints),
            "steps": steps,
        }
