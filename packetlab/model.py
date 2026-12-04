"""Display model: a decoded frame is a list of layers, each with fields that
know exactly where they live in the raw bytes.

The UI renders this tree and the hexdump from the same objects, so a field can
never be shown at an offset that does not contain it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Field:
    name: str
    value: str
    offset: int
    size: int

    def as_dict(self) -> dict[str, Any]:
        return {"name": self.name, "value": self.value, "offset": self.offset, "size": self.size}


@dataclass
class Layer:
    name: str
    offset: int
    length: int
    fields: list[Field] = field(default_factory=list)
    note: str = ""

    @property
    def end(self) -> int:
        return self.offset + self.length

    def add(self, name: str, value: Any, offset: int, size: int) -> None:
        self.fields.append(Field(name, str(value), offset, size))

    def shift(self, delta: int) -> "Layer":
        """Move the whole layer and its fields by delta, for payloads that were
        parsed on their own and then placed in a frame."""
        self.offset += delta
        for item in self.fields:
            item.offset += delta
        return self

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "offset": self.offset,
            "length": self.length,
            "note": self.note,
            "fields": [f.as_dict() for f in self.fields],
        }
