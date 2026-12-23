"""Rotated audit logs: the steps of website/docs/immutable-retention.md, a changed signing key,
and what each command says when a file was removed, cut, reordered or mixed."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import shutil
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from llm_shield_proxy import cli, demo
from llm_shield_proxy.observability import audit
from llm_shield_proxy.observability.audit import AuditLogger

SAMPLE = Path(__file__).parent / "fixtures" / "audit_1_12_0"
MARKER = "marker-path-that-no-message-may-show"
STATE = ("_durability", "_durable_sink", "_last_hash", "_sequence", "_chain_id", "_recovered", "_previous_fingerprint")


@pytest.fixture(autouse=True)
def _in_tmp_with_audit_state(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(demo, "_quiet_logging", lambda *a, **k: None)
    monkeypatch.setattr(AuditLogger, "_access_refused", audit._AccessRefusedLimit())
    for name in STATE:
        monkeypatch.setattr(AuditLogger, name, getattr(AuditLogger, name))
    for name in ("_AUDIT_SIGNING_KEY", "_AUDIT_PUBLIC_KEY_FINGERPRINT"):
        monkeypatch.setattr(audit, name, getattr(audit, name))
    yield
    AuditLogger._log_queue.join()


def _key(name: str) -> ed25519.Ed25519PrivateKey:
    path = Path(f"{name}-private.pem")
    if not path.exists():
        key = ed25519.Ed25519PrivateKey.generate()
        path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
        Path(f"{name}-public.pem").write_bytes(
            key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )
    key = serialization.load_pem_private_key(path.read_bytes(), None)
    assert isinstance(key, ed25519.Ed25519PrivateKey)
    return key


def _fingerprint(key: ed25519.Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()


def _start(path: str, key: str = "audit", mode: str = "required") -> None:
    """What a worker does when it starts: load the key, open the file, write the start record."""
    AuditLogger._log_queue.join()
    audit._AUDIT_SIGNING_KEY = _key(key)
    audit._AUDIT_PUBLIC_KEY_FINGERPRINT = _fingerprint(audit._AUDIT_SIGNING_KEY)
    AuditLogger._chain_id = os.urandom(8).hex()
    AuditLogger._sequence = 0
    AuditLogger.configure_durability(mode, path, fsync=False)
    AuditLogger.log_startup_event()


def _write(count: int = 3) -> None:
    for number in range(count):
        AuditLogger.log_proxy_event("s", MARKER, "POST", request_id=f"r-{number}")


def _three_files(name: str = "a") -> list[str]:
    _start(f"{name}.jsonl")
    for part in (1, 2):
        _write()
        os.replace(f"{name}.jsonl", f"{name}-{part}.jsonl")
    _write()
    return [f"{name}-1.jsonl", f"{name}-2.jsonl", f"{name}.jsonl"]


def _records(path: str) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()]


def _verify(*files: str, keys=("audit",), extra=()) -> int:
    return cli.audit_verify_main(
        ["--audit-log", *files, "--pubkey-file", *(f"{key}-public.pem" for key in keys), *extra]
    )


def _checkpoint(out: str, *files: str, keys=("audit",), extra=()) -> int:
    _key("checkpoint")
    return cli.audit_checkpoint_main(
        ["--audit-log", *files, "--audit-pubkey-file", *(f"{key}-public.pem" for key in keys)]
        + ["--signing-key-file", "checkpoint-private.pem", "--out", out, *extra]
    )


def _checkpoint_verify(checkpoint: str, *files: str) -> int:
    argv = ["--checkpoint", checkpoint, "--pubkey-file", "checkpoint-public.pem"]
    return cli.checkpoint_verify_main(argv + (["--audit-log", *files] if files else []))


def _from(*checkpoints: str) -> tuple:
    return ("--checkpoint", *checkpoints, "--checkpoint-pubkey-file", "checkpoint-public.pem")


def _said(capsys) -> str:
    out = "".join(capsys.readouterr())
    assert MARKER not in out
    return out


def test_two_rotations_verify_together_and_one_by_one(capsys):
    """The page: rotate, checkpoint the closed file, rotate, checkpoint again, verify."""
    first, second, current = _three_files()

    assert _verify(current, second, first) == 0  # in any order
    assert _checkpoint("cp1.json", first) == 0
    assert _checkpoint("cp2.json", second, extra=("--previous-checkpoint", "cp1.json")) == 0
    assert _checkpoint("all.json", first, second) == 0
    assert _verify(second, extra=_from("cp1.json")) == 0
    assert _verify(current, extra=_from("cp1.json", "cp2.json")) == 0
    assert _checkpoint_verify("cp2.json", second) == 0
    assert _checkpoint_verify("all.json", second, first) == 0
    assert json.loads(Path("all.json").read_text())["total_chains"] == 1
    assert "match the checkpoint" in _said(capsys)


def test_rotation_across_a_refused_key_and_a_policy_change():
    _start("a.jsonl")
    asyncio.run(AuditLogger.log_access_refused("/v1/mcp", "unknown_key", 401, "k-1", "r-1"))
    os.replace("a.jsonl", "a-1.jsonl")
    AuditLogger.log_policy_changed("1" * 64, "2" * 64)
    os.replace("a.jsonl", "a-2.jsonl")
    asyncio.run(AuditLogger.log_access_refused("/v1/mcp", "unknown_key", 401, "k-2", "r-2"))
    _start("a.jsonl", "new")

    files = ["a-1.jsonl", "a-2.jsonl", "a.jsonl"]
    assert [record["event"] for name in files for record in _records(name)] == [
        "PROXY_STARTUP", "ACCESS_REFUSED", "POLICY_CHANGED", "ACCESS_REFUSED", "PROXY_RESUME",
    ]  # fmt: skip
    assert _verify(*files, keys=("audit", "new")) == 0
    assert _checkpoint("cp1.json", files[0]) == 0
    assert _verify(files[1], extra=_from("cp1.json")) == 0
    assert _checkpoint("cp2.json", files[1], extra=("--previous-checkpoint", "cp1.json")) == 0
    assert _verify(files[2], keys=("audit", "new"), extra=_from("cp2.json")) == 0
    assert _verify(files[0], files[2], keys=("audit", "new")) == 1


def test_copytruncate_keeps_the_chain():
    _start("a.jsonl")
    _write()
    shutil.copy("a.jsonl", "a-1.jsonl")
    with open("a.jsonl", "r+") as stream:
        stream.truncate(0)
    _write()
    assert _verify("a-1.jsonl", "a.jsonl") == 0


def test_a_rotated_file_alone_is_not_verified_and_the_reason_is_named(capsys):
    _, second, _ = _three_files()
    assert _verify(second) == 1
    out = _said(capsys)
    assert "NOT VERIFIED: the log continues records" in out and "TAMPER" not in out
    assert "the first record is number 5 of its chain" in out
    assert _checkpoint("cp.json", second) == 2
    assert "number 5 of its chain" in _said(capsys)
    assert not Path("cp.json").exists()


def test_a_file_missing_in_the_middle_is_a_gap_even_with_its_checkpoint(capsys):
    first, second, current = _three_files()
    assert _checkpoint("cp.json", first, second) == 0
    assert _verify(first, current, extra=_from("cp.json")) == 1
    assert "record 5 expected, record 8 found" in _said(capsys)
    assert _checkpoint("cp2.json", first, current) == 2


def test_a_cut_file_and_a_missing_last_file_are_found_with_the_checkpoint(capsys):
    first, second, current = _three_files()
    assert _checkpoint("cp.json", first, second, current) == 0
    assert _verify(first, second, extra=_from("cp.json")) == 1
    assert "names record 10 of this chain, but the logs end at record 7" in _said(capsys)

    lines = Path(current).read_text(encoding="utf-8").splitlines(keepends=True)
    Path(current).write_text("".join(lines[:-1]), encoding="utf-8", newline="\n")
    assert _verify(first, second, current) == 0  # nothing in the files shows it
    assert _verify(first, second, current, extra=_from("cp.json")) == 1
    _said(capsys)
    assert _checkpoint_verify("cp.json", first, second, current) == 1
    assert "a.jsonl: missing or changed" in _said(capsys)

    lines = Path(second).read_text(encoding="utf-8").splitlines(keepends=True)
    Path(second).write_text("".join(lines[:-1]), encoding="utf-8", newline="\n")
    assert _verify(first, second, current) == 1  # cut before a later file: the next file shows it


def test_a_cut_tail_that_the_proxy_continued_does_not_match_the_checkpoint(capsys):
    _start("a.jsonl")
    _write()
    assert _checkpoint("cp.json", "a.jsonl") == 0
    lines = Path("a.jsonl").read_text(encoding="utf-8").splitlines(keepends=True)
    Path("a.jsonl").write_text("".join(lines[:2]), encoding="utf-8", newline="\n")
    _start("a.jsonl")
    _write()
    assert _verify("a.jsonl") == 0
    assert _verify("a.jsonl", extra=_from("cp.json")) == 1
    assert "record 4 is not the record the checkpoint names" in _said(capsys)


def test_checkpoint_of_a_growing_file_still_holds_later():
    _start("a.jsonl")
    _write()
    shutil.copy("a.jsonl", "copy.jsonl")
    assert _checkpoint("cp.json", "copy.jsonl") == 0
    _write()
    assert _verify("a.jsonl", extra=_from("cp.json")) == 0


def test_reordered_and_mixed_records_fail(capsys):
    first, second, _ = _three_files()
    _start("b.jsonl")
    _write()
    lines = Path(first).read_text(encoding="utf-8").splitlines(keepends=True)
    Path("swapped.jsonl").write_text("".join([lines[0], lines[2], lines[1], lines[3]]), encoding="utf-8", newline="\n")
    assert _verify("swapped.jsonl") == 1
    other = Path("b.jsonl").read_text(encoding="utf-8").splitlines(keepends=True)
    Path("mixed.jsonl").write_text("".join(lines + other[1:2]), encoding="utf-8", newline="\n")
    _said(capsys)
    assert _verify("mixed.jsonl") == 1
    assert "multiple chains in one file" in _said(capsys)
    assert _verify(first, first) == 1


def test_several_workers_and_a_worker_file_that_is_missing(capsys):
    files = _three_files("w1") + _three_files("w2")
    assert _verify(*files) == 0
    assert _checkpoint("cp.json", *files) == 0
    assert json.loads(Path("cp.json").read_text())["total_chains"] == 2
    assert _checkpoint_verify("cp.json", *files) == 0
    _said(capsys)
    assert _verify(*files[:3], extra=_from("cp.json")) == 0
    assert "no file was given for 1 other chain(s)" in _said(capsys)
    assert _checkpoint_verify("cp.json", *files[:3]) == 1
    assert _said(capsys).count("missing or changed") == 3
    _start("new.jsonl")
    assert _checkpoint_verify("cp.json", *files, "new.jsonl") == 1
    assert "new.jsonl: not in this checkpoint" in _said(capsys)


@pytest.mark.parametrize("rotated", [False, True])
def test_a_new_signing_key_needs_both_public_keys(rotated, capsys):
    _start("a.jsonl", "old")
    _write()
    if rotated:
        os.replace("a.jsonl", "a-1.jsonl")
        _write()
    _start("a.jsonl", "new")
    _write()
    files = ["a-1.jsonl", "a.jsonl"] if rotated else ["a.jsonl"]

    assert _verify(*files, keys=("old", "new")) == 0
    assert _checkpoint("cp.json", *files, keys=("new", "old")) == 0
    _said(capsys)
    for given, missing in (("old", "new"), ("new", "old")):
        assert _verify(*files, keys=(given,)) == 1
        out = _said(capsys)
        assert "If it is not one of your own keys, treat the records as changed" in out
        assert f"signed by key {_fingerprint(_key(missing))}, and no public key" in out
        assert f"signed by key {_fingerprint(_key(given))}" not in out
        assert _checkpoint("no.json", *files, keys=(given,)) == 2
        assert _fingerprint(_key(missing)) in _said(capsys)
    change = next(record for record in _records("a.jsonl") if record["event"] == "PROXY_RESUME")
    assert change["previous_public_key_fingerprint"] == _fingerprint(_key("old"))
    assert change["public_key_fingerprint"] == _fingerprint(_key("new"))


def test_a_new_key_and_a_new_file_are_two_chains():
    _start("a.jsonl", "old")
    _write()
    os.replace("a.jsonl", "a-1.jsonl")
    _start("a.jsonl", "new")
    _write()
    assert _verify("a-1.jsonl", "a.jsonl", keys=("old", "new")) == 0


def test_a_restart_with_the_same_key_names_no_earlier_key():
    _start("a.jsonl")
    _start("a.jsonl")
    assert [record["event"] for record in _records("a.jsonl")] == ["PROXY_STARTUP", "PROXY_RESUME"]
    assert "previous_public_key_fingerprint" not in _records("a.jsonl")[1]


@pytest.mark.parametrize("split", [False, True])
def test_another_listed_key_cannot_write_into_a_chain(split, capsys):
    """Both keys are given, but the second one signs on without a restart record."""
    _start("a.jsonl")
    _write()
    if split:
        os.replace("a.jsonl", "a-1.jsonl")
    audit._AUDIT_SIGNING_KEY = _key("other")
    audit._AUDIT_PUBLIC_KEY_FINGERPRINT = _fingerprint(_key("other"))
    _write(1)
    files = ["a-1.jsonl", "a.jsonl"] if split else ["a.jsonl"]
    assert _verify(*files, keys=("audit", "other")) == 1
    assert "names the key of the record before it" in _said(capsys)
    if split:
        assert _checkpoint("cp.json", "a-1.jsonl") == 0
        assert _verify("a.jsonl", keys=("audit", "other"), extra=_from("cp.json")) == 1


def _resume_signed_with(key: str, **fields) -> None:
    """A PROXY_RESUME record that is chained and signed correctly, by the holder of `key`."""
    audit._AUDIT_SIGNING_KEY = _key(key)
    audit._AUDIT_PUBLIC_KEY_FINGERPRINT = _fingerprint(_key(key))
    AuditLogger._enqueue_log("INFO", {"event": "PROXY_RESUME", **fields})


@pytest.mark.parametrize("claimed", [None, "other", "never-given"])
@pytest.mark.parametrize("split", [False, True])
def test_a_restart_record_must_name_the_key_before_it(claimed, split, capsys):
    """Calling a record PROXY_RESUME is not enough to bring another given key into the chain."""
    _start("a.jsonl")
    _write()
    if split:
        os.replace("a.jsonl", "a-1.jsonl")
        assert _checkpoint("cp.json", "a-1.jsonl") == 0
    fields = {"previous_public_key_fingerprint": _fingerprint(_key(claimed))} if claimed else {}
    _resume_signed_with("other", **fields)
    _write(1)
    _said(capsys)
    files = ["a-1.jsonl", "a.jsonl"] if split else ["a.jsonl"]
    assert _verify(*files, keys=("audit", "other")) == 1
    line = f"line {1 if split else 5}: no PROXY_RESUME record here that names the key of the record before it"
    out = _said(capsys)
    assert line in out and out.count("no PROXY_RESUME record here") == 1
    if split:
        assert _verify("a.jsonl", keys=("audit", "other"), extra=_from("cp.json")) == 1
        assert line in _said(capsys)


def test_a_true_key_change_in_a_rotated_file_verifies_from_the_checkpoint():
    _start("a.jsonl", "old")
    _write()
    _start("a.jsonl", "new")
    os.replace("a.jsonl", "a-1.jsonl")
    assert _checkpoint("cp.json", "a-1.jsonl", keys=("old", "new")) == 0
    _write()
    _start("a.jsonl", "newer")
    assert _verify("a.jsonl", keys=("new", "newer"), extra=_from("cp.json")) == 0
    assert _verify("a-1.jsonl", "a.jsonl", keys=("old", "new", "newer")) == 0


@pytest.mark.parametrize(("claimed", "code"), [(None, 0), ("audit", 0), ("other", 1)])
def test_a_restart_with_the_same_key(claimed, code):
    _start("a.jsonl")
    fields = {"previous_public_key_fingerprint": _fingerprint(_key(claimed))} if claimed else {}
    _resume_signed_with("audit", **fields)
    assert _verify("a.jsonl", keys=("audit", "other") if claimed == "other" else ("audit",)) == code


def test_a_record_must_verify_with_the_key_it_names(capsys):
    _start("a.jsonl")
    record = _records("a.jsonl")[0]
    record["public_key_fingerprint"] = _fingerprint(_key("other"))
    Path("a.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")
    assert _verify("a.jsonl", keys=("audit", "other")) == 1
    assert "invalid signature" in _said(capsys)


def test_an_unsigned_or_foreign_checkpoint_is_refused(capsys):
    first, second, _ = _three_files()
    assert _checkpoint("cp.json", first) == 0
    checkpoint = json.loads(Path("cp.json").read_text())
    checkpoint["chains"][0]["last_sequence"] = 3
    Path("changed.json").write_text(json.dumps(checkpoint))
    Path("list.json").write_text("[]")
    _key("other")
    for name in ("changed.json", "list.json"):
        assert _verify(second, extra=_from(name)) == 2
        assert _checkpoint("no.json", second, extra=("--previous-checkpoint", name)) == 2
    foreign = ("--checkpoint", "cp.json", "--checkpoint-pubkey-file", "other-public.pem")
    assert _verify(second, extra=foreign) == 2
    assert "signature not verified with the given key: cp.json" in _said(capsys)
    with pytest.raises(SystemExit):
        _verify(second, extra=("--checkpoint", "cp.json"))


def test_a_log_rewritten_with_an_unknown_key_reads_as_tampered(capsys):
    """Every record is signed, the chain is whole, and no given key signed any of it."""
    _start("a.jsonl", "stranger")
    _write()
    _key("audit")
    assert _verify("a.jsonl", extra=("--json-out", "out.json")) == 1
    assert "TAMPER / DISCONTINUITY DETECTED: not one record" in _said(capsys)
    result = json.loads(Path("out.json").read_text())
    assert result["chain_valid"] is False and result["chain_status"] == "broken"
    assert (result["signatures_unverified"], result["signatures_valid"], result["signatures_invalid"]) == (4, 0, 0)


def test_records_of_an_unknown_key_after_real_ones_are_counted(capsys):
    _start("a.jsonl")
    _write()
    _start("a.jsonl", "stranger")
    _start("b.jsonl")
    assert _verify("a.jsonl", "b.jsonl", extra=("--json-out", "out.json")) == 1
    result = json.loads(Path("out.json").read_text())
    assert result["chain_valid"] is False
    assert [item["signatures_unverified"] for item in result["files"]] == [1, 0]
    out = _said(capsys)
    assert "NOT VERIFIED: the log continues" in out and "treat the records as changed" in out
    assert _verify("a.jsonl", "b.jsonl", keys=("audit", "stranger"), extra=("--json-out", "out.json")) == 0
    assert json.loads(Path("out.json").read_text())["chain_valid"] is True


def test_input_that_cannot_be_read_ends_in_one_line_and_exit_2(capsys):
    first, *_ = _three_files()
    assert _checkpoint("cp.json", first) == 0
    deep = "[" * 200_000 + "]" * 200_000
    Path("deep.jsonl").write_text('{"chain_id": "a", "sequence": 1, "x": ' + deep + "}\n")
    Path("deep.json").write_text('{"chains": ' + deep + "}")
    _said(capsys)
    for run in (
        lambda: _verify("deep.jsonl"),
        lambda: _checkpoint("no.json", "deep.jsonl"),
        lambda: _verify(first, extra=_from("deep.json")),
        lambda: _checkpoint_verify("deep.json", first),
    ):
        assert run() == 2
        assert "nested too deeply" in _said(capsys)

    for name in ("terminal_hash", "source_sha256"):
        signed = json.loads(Path("cp.json").read_text())
        del signed["chains"][0][name]
        for field in ("signature", "manifest_hash", "signing_key_fingerprint"):
            del signed[field]
        body = json.dumps(signed, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        key = _key("checkpoint")
        signed["manifest_hash"] = hashlib.sha256(body).hexdigest()
        signed["signature"] = base64.b64encode(key.sign(body)).decode()
        signed["signing_key_fingerprint"] = _fingerprint(key)
        Path("short.json").write_text(json.dumps(signed))
        _said(capsys)
        assert _verify(first, extra=_from("short.json")) == 2
        assert "a field is missing" in _said(capsys)
        assert _checkpoint_verify("short.json", first) == 2
        assert "a field is missing" in _said(capsys)


def test_values_from_a_file_are_printed_without_control_characters(capsys):
    record = {"chain_id": "a\x1b[2Jb\u202e\nAudit chain: VALID", "sequence": 1, "hash": "\x1b]0;x\x07"}
    Path("a.jsonl").write_text(json.dumps(record) + "\n")
    _key("audit")
    assert _verify("a.jsonl") == 1
    out = _said(capsys)
    assert not {"\x1b", "\x07", "\u202e"} & set(out)
    assert "a\\x1b[2Jb\\u202e\\nAudit chain: VALID" in out


def test_a_cut_and_continued_file_needs_the_earlier_checkpoint():
    """Why the page asks for --previous-checkpoint every time."""
    _start("a.jsonl")
    _write()
    assert _checkpoint("cp.json", "a.jsonl") == 0
    lines = Path("a.jsonl").read_text(encoding="utf-8").splitlines(keepends=True)
    Path("a.jsonl").write_text("".join(lines[:2]), encoding="utf-8", newline="\n")
    _start("a.jsonl")
    _write()
    assert _checkpoint("cp2.json", "a.jsonl") == 0
    assert _checkpoint("cp3.json", "a.jsonl", extra=("--previous-checkpoint", "cp.json")) == 2


def test_an_old_key_after_a_checkpointed_change_is_found():
    _start("a.jsonl", "old")
    _start("a.jsonl", "new")
    os.replace("a.jsonl", "a-1.jsonl")
    assert _checkpoint("cp.json", "a-1.jsonl", keys=("old", "new")) == 0
    audit._AUDIT_SIGNING_KEY = _key("old")
    audit._AUDIT_PUBLIC_KEY_FINGERPRINT = _fingerprint(_key("old"))
    _write(1)
    assert _verify("a.jsonl", keys=("old", "new"), extra=_from("cp.json")) == 1
    assert _verify("a-1.jsonl", "a.jsonl", keys=("old", "new"), extra=_from("cp.json")) == 1


def test_a_changed_checkpoint_key_is_given_by_name():
    first, second, _ = _three_files()
    assert _checkpoint("cp.json", first) == 0
    os.replace("checkpoint-private.pem", "old-checkpoint-private.pem")
    os.replace("checkpoint-public.pem", "old-checkpoint-public.pem")
    previous = ("--previous-checkpoint", "cp.json")
    assert _checkpoint("cp2.json", second, extra=previous) == 2
    named = (*previous, "--checkpoint-pubkey-file", "old-checkpoint-public.pem")
    assert _checkpoint("cp2.json", second, extra=named) == 0


def test_an_empty_or_absent_file_is_named(capsys):
    first, *_ = _three_files()
    Path("empty.jsonl").touch()
    for name in ("empty.jsonl", "absent.jsonl"):
        assert _verify(first, name) == 1
        assert _checkpoint("no.json", first, name) == 2
        assert name in _said(capsys)


def test_logs_of_1_12_0(capsys):
    """Written by 1.12.0: a rotation, then a restart with a new key, which 1.12.0 did not record."""
    first, second = (str(SAMPLE / name) for name in ("audit-1.jsonl", "audit-2.jsonl"))
    keys = [str(SAMPLE / name) for name in ("key-a-public.pem", "key-b-public.pem")]
    one_key = Path("audit-2.jsonl")
    one_key.write_text(Path(second).read_text(encoding="utf-8").splitlines()[0] + "\n", encoding="utf-8")

    rotated = ["--audit-log", first, "--audit-log", str(one_key), "--pubkey-file", keys[0]]
    assert cli.audit_verify_main([*rotated, "--json-out", "out.json"]) == 0
    assert [item["chain_status"] for item in json.loads(Path("out.json").read_text())["files"]] == ["verified"] * 2
    assert cli.audit_verify_main(["--audit-log", first, "--pubkey-file", keys[0], "--json-out", "one.json"]) == 0
    assert json.loads(Path("one.json").read_text())["chain_status"] == "verified"

    _said(capsys)
    assert cli.audit_verify_main(["--audit-log", first, second, "--pubkey-file", *keys]) == 1
    assert "line 2: no PROXY_RESUME record here that names the key" in _said(capsys)
