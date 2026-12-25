"""rotary tests: rotation policy, risk plan, proof chain, dual-format consistency."""
from __future__ import annotations

import json
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from rotary import audit, passes, proof_chain, render_json, render_text  # noqa: E402

TODAY = date(2026, 1, 1)


def setup(tmp_path: Path, creds: list[dict], **kwargs):
    cfg = {"credentials": creds, **kwargs}
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    return str(path)


def cred(**kwargs):
    base = dict(id="svc", owner="platform", system="api", last_rotated="2025-12-01",
                max_age_days=90, shared=False, active=True, rotations=["2025-12-01"])
    base.update(kwargs)
    return base


def test_clean_credential(tmp_path):
    report = audit(setup(tmp_path, [cred()]), today=TODAY)
    assert not report.findings
    assert any("not proof of safety" in n for n in report.notes)


def test_overdue_and_active_expired(tmp_path):
    report = audit(setup(tmp_path, [cred(last_rotated="2025-01-01")]), today=TODAY)
    rules = {f.rule for f in report.findings}
    assert {"RT001", "RT006"} <= rules


def test_shared_and_ownerless(tmp_path):
    report = audit(setup(tmp_path, [cred(shared=True, owner="")]), today=TODAY)
    assert {"RT002", "RT003"} <= {f.rule for f in report.findings}


def test_rapid_rotation(tmp_path):
    report = audit(setup(tmp_path, [cred(rotations=["2025-12-01", "2025-12-03"])]), today=TODAY)
    assert "RT004" in {f.rule for f in report.findings}


def test_never_rotated(tmp_path):
    report = audit(setup(tmp_path, [cred(last_rotated=None, rotations=[])]), today=TODAY)
    assert "RT005" in {f.rule for f in report.findings}


def test_proof_chain_deterministic():
    first, digest = proof_chain(["b", "a"])
    second, digest2 = proof_chain(["b", "a"])
    assert first == second and digest == digest2
    assert proof_chain(["a", "b"])[1] != digest


def test_plan_is_risk_ordered(tmp_path):
    low = cred(id="low")
    high = cred(id="high", shared=True, owner="", last_rotated="2025-01-01")
    report = audit(setup(tmp_path, [low, high]), today=TODAY)
    assert report.plan[0] == "high"


def test_text_json_and_gate(tmp_path):
    report = audit(setup(tmp_path, [cred(shared=True)]), today=TODAY)
    payload = json.loads(render_json(report))
    assert [f["rule"] for f in payload["findings"]] == [f.rule for f in report.sorted()]
    assert all(f.rule in render_text(report) for f in report.findings)
    assert not passes(report, "high")

def test_missing_input_exits_two(tmp_path):
    import importlib
    cli = importlib.import_module("rotary.__main__")
    assert cli.main(['--inventory', str(tmp_path / "missing-input")]) == 2
