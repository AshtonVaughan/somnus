from pathlib import Path

import pytest

from somnus.core import Budget, Finding, Severity, Status, Store, Target
from somnus.core.artifact import Artifact, ArtifactKind


def test_target_from_path(tmp_path: Path):
    p = tmp_path / "hello.bin"
    p.write_bytes(b"\x7fELFfake")
    t = Target.from_path(p)
    assert t.size == 8
    assert len(t.sha256) == 64


def test_store_roundtrip(tmp_path: Path):
    p = tmp_path / "hello.bin"
    p.write_bytes(b"data")
    t = Target.from_path(p)
    store = Store(tmp_path / "db.sqlite")
    store.save_target(t)

    f = Finding(id="", target_sha256=t.sha256, kind="stack_bof",
                title="test", description="desc", source_adapter="unit",
                severity=Severity.HIGH, status=Status.SUSPECTED)
    fid = store.add_finding(f)
    assert fid

    a = Artifact(id="", target_sha256=t.sha256, kind=ArtifactKind.NOTE,
                 source_adapter="unit", content="hi")
    aid = store.add_artifact(a)
    assert aid

    assert len(store.findings(t.sha256)) == 1
    assert len(store.artifacts(t.sha256)) == 1


def test_budget_exhaustion():
    b = Budget(max_tool_calls=2)
    b.record(tool_call=True)
    assert not b.exhausted()[0]
    b.record(tool_call=True)
    assert b.exhausted()[0]
