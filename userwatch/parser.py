"""Lecture et regroupement des enregistrements auditd (aucune interprétation ici)."""
from __future__ import annotations

import re
import time
from collections import OrderedDict
from dataclasses import dataclass, field

HEADER = re.compile(r"^(?:node=(\S+) )?type=(\S+) msg=audit\((\d+\.\d+):(\d+)\):\s?(.*)$", re.S)
FIELD = re.compile(r"""([A-Za-z_][A-Za-z0-9_\-]*(?:\[\d+\])?)=("[^"]*"|'[^']*'|\S*)""")
HEX = re.compile(r"^(?:[0-9A-Fa-f]{2})+$")


@dataclass
class Record:
    type: str
    fields: dict


@dataclass
class Event:
    ts: float
    serial: int
    node: str
    records: list = field(default_factory=list)
    raw: list = field(default_factory=list)
    seen_at: float = 0.0

    def first(self, rtype: str) -> dict | None:
        return next((r.fields for r in self.records if r.type == rtype), None)

    def all(self, rtype: str) -> list:
        return [r.fields for r in self.records if r.type == rtype]


def decode(value: str | None) -> str:
    """Valeur auditd « non fiable » : entre guillemets = littérale, sinon hexadécimale."""
    if value is None or value in ("(null)", "?"):
        return ""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    if HEX.match(value):
        return bytes.fromhex(value).decode("utf-8", "replace").rstrip("\0").replace("\0", " ")
    return value


def parse_line(line: str):
    """Retourne (node, type, ts, serial, champs) ou None si la ligne est malformée."""
    match = HEADER.match(line.rstrip("\r\n"))
    if not match:
        return None
    node, rtype, ts, serial, body = match.groups()
    body, _, enriched = body.partition("\x1d")
    inner = ""
    start = body.find("msg='")
    if start >= 0:
        end = body.rfind("'")
        inner = body[start + 5 : end if end > start + 4 else len(body)]
        body = body[:start] + body[end + 1 :]
    fields = dict(FIELD.findall(body))
    for part in (inner, enriched):
        for key, value in FIELD.findall(part):
            fields.setdefault(key, value)  # ne jamais écraser uid/auid de l'en-tête
    return node or "", rtype, float(ts), int(serial), fields


class Assembler:
    """Regroupe les enregistrements par (node, horodatage, numéro), même entrelacés."""

    def __init__(self, timeout: float = 2.0, remember: int = 20000):
        self.timeout = timeout
        self.remember = remember
        self.pending: OrderedDict = OrderedDict()
        self.done: OrderedDict = OrderedDict()
        self.malformed = 0

    def feed(self, line: str) -> list:
        parsed = parse_line(line)
        if parsed is None:
            if line.strip():
                self.malformed += 1
            return []
        node, rtype, ts, serial, fields = parsed
        key = (node, ts, serial)
        if key in self.done:
            return []
        event = self.pending.get(key)
        if event is None:
            event = self.pending[key] = Event(ts, serial, node)
        event.seen_at = time.monotonic()
        if line not in event.raw:
            event.raw.append(line)
            if rtype != "EOE":
                event.records.append(Record(rtype, fields))
        standalone = rtype.startswith(("USER_", "CRED_")) and len(event.records) == 1
        if standalone or rtype in ("PROCTITLE", "EOE"):
            return [self._finish(key)]
        return []

    def flush(self, force: bool = False) -> list:
        now = time.monotonic()
        keys = [k for k, e in self.pending.items() if force or now - e.seen_at >= self.timeout]
        return [self._finish(k) for k in keys]

    def _finish(self, key):
        self.done[key] = None
        while len(self.done) > self.remember:
            self.done.popitem(last=False)
        return self.pending.pop(key)
