"""rotary - credential rotation proof engine.

Zero dependency. Reads a credential inventory, proves which secrets are overdue,
shared, ownerless or rotated too quickly, and emits a deterministic rotation
plan with a SHA-256 hash chain. Every finding carries the inventory line and
the raw evidence line.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import date

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    why: str


RULES: tuple[Rule, ...] = (
    Rule("RT001", "overdue rotation", "high", "credential exceeded its maximum age"),
    Rule("RT002", "shared credential", "high", "one secret is used by more than one principal"),
    Rule("RT003", "owner missing", "medium", "no accountable owner for rotation"),
    Rule("RT004", "rapid re-rotation", "medium", "successive secrets overlapped inside the minimum gap"),
    Rule("RT005", "never rotated", "critical", "no rotation date recorded at all"),
    Rule("RT006", "active but expired", "critical", "credential marked active although its age is beyond policy"),
)
RULE_BY_ID = {r.id: r for r in RULES}


@dataclass(frozen=True)
class Finding:
    source: str
    line: int
    rule: str
    title: str
    severity: str
    why: str
    evidence: str

    def as_dict(self) -> dict:
        return {
            "source": self.source, "line": self.line, "rule": self.rule,
            "title": self.title, "severity": self.severity, "why": self.why,
            "evidence": self.evidence,
        }


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    credentials: int = 0
    plan: list[str] = field(default_factory=list)
    proof: str = ""

    def sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEV_ORDER[f.severity], f.source, f.line, f.rule))

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def as_dict(self) -> dict:
        return {
            "findings": [f.as_dict() for f in self.sorted()],
            "finding_count": len(self.findings),
            "counts": self.counts(),
            "credentials": self.credentials,
            "rotation_plan": self.plan,
            "proof_sha256": self.proof,
            "notes": self.notes,
            "errors": self.errors,
        }


def _day(value: object) -> date | None:
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def _line_of(text: str, needle: str) -> int:
    for idx, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return idx
    return 0


def proof_chain(entries: list[str]) -> tuple[list[str], str]:
    """Deterministic SHA-256 chain over rotation-plan entries."""
    digest = "0" * 64
    steps: list[str] = []
    for entry in entries:
        digest = hashlib.sha256((digest + "|" + entry).encode("utf-8")).hexdigest()
        steps.append(digest)
    return steps, digest


def audit(inventory_path: str, today: date | None = None) -> Report:
    """Audit credential inventory. `today` is injectable for reproducible tests."""
    report = Report()
    reference = today or date.today()
    try:
        with open(inventory_path, encoding="utf-8") as fh:
            raw = fh.read()
        cfg = json.loads(raw)
    except (OSError, ValueError) as exc:
        report.errors.append(f"{inventory_path}: {exc}")
        return report
    entries = cfg.get("credentials") if isinstance(cfg, dict) else None
    if not isinstance(entries, list):
        report.errors.append(f"{inventory_path}: expected a JSON object with a 'credentials' list")
        return report

    try:
        min_gap = int(cfg.get("min_gap_days", 7))
    except (TypeError, ValueError):
        min_gap = 7
    source = inventory_path.split("/")[-1].split("\\")[-1]
    scored: list[tuple[int, str, int]] = []

    def add(rule_id: str, line: int, evidence: str) -> None:
        rule = RULE_BY_ID[rule_id]
        report.findings.append(Finding(source, line, rule.id, rule.title,
                                       rule.severity, rule.why, evidence[:200]))

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("id") or "")
        if not name:
            continue
        report.credentials += 1
        lineno = _line_of(raw, f'"{name}"')
        evidence = raw.splitlines()[lineno - 1].strip() if lineno else f"id={name}"
        score = 0
        last = _day(entry.get("last_rotated"))
        try:
            max_age = int(entry.get("max_age_days", 90))
        except (TypeError, ValueError):
            max_age = 90
        rotations = [_day(x) for x in (entry.get("rotations") or [])]
        rotations = [d for d in rotations if d is not None]
        if not rotations and last is None:
            add("RT005", lineno, f"id={name} no rotation record")
            score += 4
        if last is not None:
            age = (reference - last).days
            if age > max_age:
                add("RT001", lineno, f"id={name} age={age}d max={max_age}d")
                score += 3
                if entry.get("active"):
                    add("RT006", lineno, f"id={name} active=true age={age}d")
                    score += 3
        if entry.get("shared"):
            add("RT002", lineno, f"id={name} shared=true principals={entry.get('principals')}")
            score += 2
        if not entry.get("owner"):
            add("RT003", lineno, f"id={name} owner missing")
            score += 1
        ordered = sorted(rotations)
        for prev, curr in zip(ordered, ordered[1:]):
            if (curr - prev).days < min_gap:
                add("RT004", lineno, f"id={name} gap={(curr - prev).days}d min={min_gap}d")
                score += 2
                break
        scored.append((score, name, lineno))

    report.plan = [name for _, name, _ in sorted(scored, reverse=True)]
    _, report.proof = proof_chain(report.plan)
    if not report.findings:
        report.notes.append("all credentials passed rotation policy; absence of findings is not proof of safety")
    report.notes.append("proof chain covers plan order only, not the live secret store")
    return report


def render_text(report: Report) -> str:
    lines = [
        "rotary report",
        f"  credentials : {report.credentials}",
        f"  findings    : {len(report.findings)}",
        f"  plan        : {', '.join(report.plan) or '(none)'}",
        f"  proof       : {report.proof}",
    ]
    for f in report.sorted():
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.source}:{f.line} {f.title}")
        lines.append(f"             evidence: {f.evidence}")
    for n in report.notes:
        lines.append(f"  note: {n}")
    for e in report.errors:
        lines.append(f"  error: {e}")
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.as_dict(), indent=2, ensure_ascii=False)


def passes(report: Report, fail_on: str | None) -> bool:
    if not fail_on or fail_on == "none":
        return True
    order = {s: i for i, s in enumerate(SEVERITIES)}
    limit = order.get(fail_on, len(SEVERITIES))
    return all(order[f.severity] > limit for f in report.findings)
