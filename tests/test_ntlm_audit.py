"""Tests for ntlm-audit checks, parsers and CLI."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from ntlm_audit import __version__
from ntlm_audit.cli import main
from ntlm_audit.core import (
    NTLM_FLAGS,
    AuditError,
    Event,
    audit_event,
    audit_events,
    audit_file,
    audit_text,
    build_event,
    detect_format,
    normalize_version,
    parse_events_csv,
    parse_events_json,
    parse_events_jsonl,
    parse_flags,
    resolve_version,
)


def codes(findings: list) -> list[str]:
    return [finding.code for finding in findings]


def make_event(**overrides: object) -> Event:
    values: dict[str, object] = {"source": "capture.json", "index": 1}
    values.update(overrides)
    return Event(**values)  # type: ignore[arg-type]


def test_ntlmv1_explicit_version_reports_downgrade() -> None:
    findings = audit_event(
        make_event(version="ntlmv1", user="alice", domain="CORP", target="fileserver")
    )
    assert codes(findings) == ["ntlmv1_downgrade"]
    finding = findings[0]
    assert finding.severity == "critical"
    assert finding.actor() == "CORP\\alice"
    assert finding.location() == "capture.json event 1 CORP\\alice@fileserver"
    assert finding.message == "NTLMv1 was negotiated; this is a downgrade from NTLMv2"
    assert finding.to_dict() == {
        "code": "ntlmv1_downgrade",
        "severity": "critical",
        "source": "capture.json",
        "event": 1,
        "user": "alice",
        "domain": "CORP",
        "target": "fileserver",
        "message": "NTLMv1 was negotiated; this is a downgrade from NTLMv2",
    }


def test_resolve_version_from_flags() -> None:
    assert resolve_version(make_event(version="ntlmv1")) == "ntlmv1"
    assert resolve_version(make_event(flags=NTLM_FLAGS["NEGOTIATE_NTLM"])) == "ntlmv1"
    flags = NTLM_FLAGS["NEGOTIATE_NTLM"] | NTLM_FLAGS["NEGOTIATE_EXTENDED_SESSIONSECURITY"]
    assert resolve_version(make_event(flags=flags)) == "ntlmv2"
    assert resolve_version(make_event(flags=NTLM_FLAGS["NEGOTIATE_UNICODE"])) == "lm"
    assert resolve_version(make_event()) is None
    findings = audit_event(make_event(flags=NTLM_FLAGS["NEGOTIATE_UNICODE"]))
    assert [(f.code, f.severity) for f in findings] == [("lm_authentication", "critical")]
    assert (
        findings[0].message
        == "LM authentication was negotiated; the LM response is weak and easy to crack"
    )


def test_lm_response_and_weak_key_strength() -> None:
    findings = audit_event(make_event(version="ntlmv2", lm_response=True, key_bits=56))
    assert [(f.code, f.severity) for f in findings] == [
        ("lm_response", "high"),
        ("weak_key_strength", "high"),
    ]
    assert findings[1].message == "negotiated key strength is 56 bits; 128 bits is required"
    assert audit_event(make_event(version="ntlmv2", lm_response=False, key_bits=128)) == []


def test_flag_based_signing_sealing_and_encryption() -> None:
    flags = NTLM_FLAGS["NEGOTIATE_NTLM"] | NTLM_FLAGS["NEGOTIATE_EXTENDED_SESSIONSECURITY"]
    findings = audit_event(make_event(flags=flags))
    assert [(f.code, f.severity) for f in findings] == [
        ("signing_missing", "high"),
        ("sealing_missing", "medium"),
        ("no_128bit_encryption", "medium"),
    ]
    full = (
        flags
        | NTLM_FLAGS["NEGOTIATE_SIGN"]
        | NTLM_FLAGS["NEGOTIATE_SEAL"]
        | NTLM_FLAGS["NEGOTIATE_128"]
    )
    assert audit_event(make_event(flags=full)) == []


def test_explicit_signing_and_sealing_override_flags() -> None:
    flags = (
        NTLM_FLAGS["NEGOTIATE_NTLM"]
        | NTLM_FLAGS["NEGOTIATE_EXTENDED_SESSIONSECURITY"]
        | NTLM_FLAGS["NEGOTIATE_SIGN"]
        | NTLM_FLAGS["NEGOTIATE_SEAL"]
        | NTLM_FLAGS["NEGOTIATE_128"]
    )
    findings = audit_event(make_event(flags=flags, signing=False, sealing=False))
    assert codes(findings) == ["signing_missing", "sealing_missing"]
    bare = (
        NTLM_FLAGS["NEGOTIATE_NTLM"]
        | NTLM_FLAGS["NEGOTIATE_EXTENDED_SESSIONSECURITY"]
        | NTLM_FLAGS["NEGOTIATE_128"]
    )
    assert codes(audit_event(make_event(flags=bare, signing=True, sealing=True))) == []
    assert audit_event(make_event(version="ntlmv2", signing=True, sealing=True)) == []


def test_channel_binding_and_transport_checks() -> None:
    findings = audit_event(make_event(version="ntlmv2", channel_binding=False, transport="smb"))
    assert [(f.code, f.severity) for f in findings] == [
        ("channel_binding_missing", "high"),
        ("unprotected_transport", "high"),
    ]
    assert findings[1].message == "credentials are sent over smb without TLS"
    assert (
        audit_event(make_event(version="ntlmv2", channel_binding=True, transport="smb", tls=True))
        == []
    )
    assert audit_event(make_event(version="ntlmv2", channel_binding=True, transport="https")) == []
    protected = audit_event(
        make_event(version="ntlmv2", channel_binding=True, transport="ldap", tls=False)
    )
    assert [(f.code, f.severity) for f in protected] == [("unprotected_transport", "high")]


def test_anonymous_logon_and_clean_event() -> None:
    for value in (None, "", "anonymous", "ANONYMOUS LOGON"):
        built = build_event({"user": value, "ntlm_version": "NTLMv2"}, "capture.json", 1)
        findings = audit_event(built)
        assert [(f.code, f.severity) for f in findings] == [("anonymous_logon", "medium")]
    assert audit_event(make_event(version="ntlmv2", user="alice")) == []
    assert audit_event(make_event(version="ntlmv2")) == []
    assert audit_events([]) == []
    assert audit_events([make_event(version="ntlmv2", user="alice")]) == []


def test_parse_flags_accepts_names_numbers_and_aliases() -> None:
    assert parse_flags(None) is None
    assert parse_flags("") is None
    assert parse_flags(0x200) == NTLM_FLAGS["NEGOTIATE_NTLM"]
    assert parse_flags("0x00080210") == 0x00080210
    assert parse_flags("537395728") == 537395728
    assert parse_flags(["NEGOTIATE_NTLM", "ess", "sign"]) == (
        NTLM_FLAGS["NEGOTIATE_NTLM"]
        | NTLM_FLAGS["NEGOTIATE_EXTENDED_SESSIONSECURITY"]
        | NTLM_FLAGS["NEGOTIATE_SIGN"]
    )
    assert parse_flags("NEGOTIATE_NTLM|ntlm|seal") == (
        NTLM_FLAGS["NEGOTIATE_NTLM"] | NTLM_FLAGS["NEGOTIATE_SEAL"]
    )
    assert parse_flags("target-info, 128") == (
        NTLM_FLAGS["NEGOTIATE_TARGET_INFO"] | NTLM_FLAGS["NEGOTIATE_128"]
    )


@pytest.mark.parametrize(
    ("value", "match"),
    [
        (True, "invalid flags value"),
        (-1, "must not be negative"),
        ("-5", "must not be negative"),
        ("NEGOTIATE_NTLM|BOGUS", "unknown NTLM flag 'BOGUS'"),
        (["NTLM", "ALSO_BAD"], "unknown NTLM flag 'ALSO_BAD'"),
        ([123], "invalid flag entry"),
        ([], "empty flags list"),
        ({"a": 1}, "invalid flags value"),
    ],
)
def test_parse_flags_errors(value: object, match: str) -> None:
    with pytest.raises(AuditError, match=match):
        parse_flags(value)


def test_normalize_version() -> None:
    assert normalize_version("NTLMv1") == "ntlmv1"
    assert normalize_version(" ntlmv2-session ") == "ntlmv2"
    assert normalize_version("v2") == "ntlmv2"
    assert normalize_version("LMv1") == "lm"
    assert normalize_version("ntlmv1-ess") == "ntlmv1"
    assert normalize_version("   ") is None
    with pytest.raises(AuditError, match="unknown NTLM version"):
        normalize_version("NTLMv9")


@pytest.mark.parametrize(
    ("mapping", "match"),
    [
        ({}, "event has no recognized fields"),
        ({"user": 5}, "invalid user value"),
        ({"domain": ["CORP"]}, "invalid domain value"),
        ({"ntlm_version": "NTLMv9"}, "unknown NTLM version"),
        ({"channel_binding": "maybe"}, "invalid channel_binding value"),
        ({"channel_binding": 2}, "invalid channel_binding value"),
        ({"signing": [True]}, "invalid signing value"),
        ({"tls": "unknown"}, "invalid tls value"),
        ({"key_bits": "abc"}, "invalid key_bits value"),
        ({"key_bits": True}, "invalid key_bits value"),
        ({"key_bits": -1}, "key_bits must not be negative"),
        ({"lm_response": {}}, "invalid lm_response value"),
        ({"flags": "NOPE"}, "unknown NTLM flag"),
    ],
)
def test_build_event_errors(mapping: dict[str, object], match: str) -> None:
    with pytest.raises(AuditError, match=match):
        build_event(mapping, "capture.json", 1)


def test_build_event_accepts_words_numbers_and_server_alias() -> None:
    built = build_event(
        {
            "User": " alice ",
            "Domain": "CORP",
            "Server": "dc01",
            "ntlm_version": "NTLMv2",
            "flags": "0x20080210",
            "channel_binding": "required",
            "signing": 1,
            "sealing": "no",
            "transport": " LDAP ",
            "tls": "false",
            "lm_response": "0",
            "key_bits": "128",
            "workstation": "WS01",
            "timestamp": "2026-01-01T10:00:00Z",
            "ignored": "x",
        },
        "capture.json",
        3,
    )
    assert built.source == "capture.json"
    assert built.index == 3
    assert (built.user, built.domain, built.target) == ("alice", "CORP", "dc01")
    assert built.workstation == "WS01"
    assert built.version == "ntlmv2"
    assert built.flags == 0x20080210
    assert built.channel_binding is True
    assert built.signing is True
    assert built.sealing is False
    assert built.transport == "ldap"
    assert built.tls is False
    assert built.lm_response is False
    assert built.key_bits == 128
    assert built.timestamp == "2026-01-01T10:00:00Z"


def test_parse_events_json_shapes() -> None:
    items = [
        {
            "user": "alice",
            "ntlm_version": "NTLMv2",
            "flags": ["NTLM", "ESS", "SIGN", "SEAL", "128"],
        },
        {"user": "bob", "ntlm_version": "NTLMv1"},
    ]
    for text in (json.dumps(items), json.dumps({"events": items})):
        events = parse_events_json(text, "capture.json")
        assert [(e.source, e.index, e.user, e.version) for e in events] == [
            ("capture.json", 1, "alice", "ntlmv2"),
            ("capture.json", 2, "bob", "ntlmv1"),
        ]
    single = parse_events_json('{"user": "carol", "flags": "NEGOTIATE_NTLM"}', "one.json")
    assert len(single) == 1
    assert single[0].user == "carol"
    assert resolve_version(single[0]) == "ntlmv1"
    assert parse_events_json("[]", "capture.json") == []
    assert parse_events_json('{"events": []}', "capture.json") == []


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ("{broken", "invalid JSON"),
        ('"text"', "cannot find NTLM events"),
        ("42", "cannot find NTLM events"),
        ('{"events": {}}', "'events' must be a list"),
        ('{"events": ["bad"]}', "event 1: event is not an object"),
        ('[{"user": "a"}, 5]', "event 2: event is not an object"),
        ('[{"nothing": 1}]', "event 1: event has no recognized fields"),
        ('{"events": [{"key_bits": "x"}]}', "event 1: invalid key_bits value"),
    ],
)
def test_parse_events_json_errors(text: str, match: str) -> None:
    with pytest.raises(AuditError, match=match):
        parse_events_json(text, "capture.json")


def test_parse_events_jsonl() -> None:
    text = (
        '{"user": "alice", "ntlm_version": "NTLMv2"}\n'
        "\n"
        '  {"user": "bob", "ntlm_version": "NTLMv1"}  \n'
    )
    events = parse_events_jsonl(text, "capture.jsonl")
    assert [(e.source, e.index, e.user) for e in events] == [
        ("capture.jsonl", 1, "alice"),
        ("capture.jsonl", 2, "bob"),
    ]
    assert parse_events_jsonl("", "capture.jsonl") == []
    with pytest.raises(AuditError, match="invalid JSON on line 2"):
        parse_events_jsonl('{"user": "a"}\n{oops\n', "capture.jsonl")
    with pytest.raises(AuditError, match="line 1 is not an object"):
        parse_events_jsonl("[1, 2]\n", "capture.jsonl")
    with pytest.raises(AuditError, match=r"event 1 \(line 2\): event has no recognized fields"):
        parse_events_jsonl("\n{}\n", "capture.jsonl")


def test_parse_events_csv() -> None:
    text = (
        "user,domain,target,ntlm_version,flags,channel_binding,tls,transport,"
        "lm_response,key_bits,note\n"
        "alice,CORP,fs01,NTLMv1,NTLM|56,false,,smb,true,56,x\n"
        ',CORP,,,"NTLM;ESS;SIGN;SEAL;128",required,true,https,,,\n'
        "\n"
        "bob,,,NTLMv2,,,,,,\n"
    )
    events = parse_events_csv(text, "capture.csv")
    assert [(e.index, e.user, e.domain, e.target, e.version) for e in events] == [
        (1, "alice", "CORP", "fs01", "ntlmv1"),
        (2, None, "CORP", None, None),
        (3, "bob", None, None, "ntlmv2"),
    ]
    first = events[0]
    assert first.flags == NTLM_FLAGS["NEGOTIATE_NTLM"] | NTLM_FLAGS["NEGOTIATE_56"]
    assert first.channel_binding is False
    assert first.lm_response is True
    assert first.key_bits == 56
    assert first.tls is None
    second = events[1]
    assert second.channel_binding is True
    assert second.tls is True
    assert second.flags == (
        NTLM_FLAGS["NEGOTIATE_NTLM"]
        | NTLM_FLAGS["NEGOTIATE_EXTENDED_SESSIONSECURITY"]
        | NTLM_FLAGS["NEGOTIATE_SIGN"]
        | NTLM_FLAGS["NEGOTIATE_SEAL"]
        | NTLM_FLAGS["NEGOTIATE_128"]
    )
    assert codes(audit_events(events)) == [
        "ntlmv1_downgrade",
        "lm_response",
        "weak_key_strength",
        "signing_missing",
        "sealing_missing",
        "no_128bit_encryption",
        "channel_binding_missing",
        "unprotected_transport",
        "anonymous_logon",
    ]


def test_parse_events_csv_errors() -> None:
    with pytest.raises(AuditError, match="empty CSV"):
        parse_events_csv("  \n\n", "capture.csv")
    with pytest.raises(AuditError, match="needs a header with at least one event column"):
        parse_events_csv("host,status\nDC01,up\n", "capture.csv")
    with pytest.raises(AuditError, match="capture.csv: event 1: unknown NTLM flag 'BOGUS'"):
        parse_events_csv("user,flags\nalice,BOGUS\n", "capture.csv")
    with pytest.raises(AuditError, match="capture.csv: event 1: invalid key_bits value 'x'"):
        parse_events_csv("user,key_bits\nalice,x\n", "capture.csv")
    assert parse_events_csv("user\n\n", "capture.csv") == []


def test_detect_format() -> None:
    assert detect_format("capture.json", "") == "json"
    assert detect_format("capture.jsonl", "") == "jsonl"
    assert detect_format("capture.ndjson", "") == "jsonl"
    assert detect_format("capture.csv", "") == "csv"
    assert detect_format("export.txt", '[{"user": "a"}]') == "json"
    assert detect_format("export.txt", '{"user": "a"}') == "json"
    assert detect_format("export.txt", '{\n  "user": "a"\n}') == "json"
    assert detect_format("export.txt", '{"user": "a"}\n{"user": "b"}\n') == "jsonl"
    assert detect_format("export.txt", '{"user": "a"}\n[broken\n') == "json"
    assert detect_format("export.txt", "user,domain\nalice,CORP\n") == "csv"
    with pytest.raises(AuditError, match="cannot detect format of empty file"):
        detect_format("export.txt", "  \n")


def test_audit_text_and_file_overrides_errors(tmp_path: Path) -> None:
    text = '{"user": "alice", "ntlm_version": "NTLMv1"}'
    assert codes(audit_text(text, "json", "x.json")) == ["ntlmv1_downgrade"]
    with pytest.raises(AuditError, match="unknown input format"):
        audit_text(text, "xml", "x.xml")
    dummy = tmp_path / "dummy.json"
    dummy.write_text(text, encoding="utf-8")
    with pytest.raises(AuditError, match="unknown input format"):
        audit_file(str(dummy), "xml")
    notes = tmp_path / "notes.txt"
    notes.write_text('{"user": "alice", "ntlm_version": "NTLMv1"}\n', encoding="utf-8")
    assert codes(audit_file(str(notes))) == ["ntlmv1_downgrade"]
    assert codes(audit_file(str(notes), "jsonl")) == ["ntlmv1_downgrade"]
    with pytest.raises(AuditError, match="cannot read"):
        audit_file(str(tmp_path / "missing.json"))
    binary = tmp_path / "binary.json"
    binary.write_bytes(b"\xff\xfe")
    with pytest.raises(AuditError, match="cannot read"):
        audit_file(str(binary))


def test_cli_text_and_json_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    jsonl = tmp_path / "capture.jsonl"
    jsonl.write_text(
        '{"user": "alice", "domain": "CORP", "target": "fs01", "ntlm_version": "NTLMv1", '
        '"channel_binding": false}\n'
        '{"user": "bob", "domain": "CORP", "target": "dc01", '
        '"flags": ["NTLM", "ESS", "SIGN", "SEAL", "128"]}\n',
        encoding="utf-8",
    )
    table = tmp_path / "capture.csv"
    table.write_text(
        "user,domain,target,flags,channel_binding,transport,tls\n"
        "carol,CORP,app01,NTLM|SIGN|SEAL,false,smb,\n",
        encoding="utf-8",
    )
    assert main([str(table), str(jsonl)]) == 1
    out = capsys.readouterr().out
    assert out.startswith("Findings:\n")
    assert (
        "  [critical] ntlmv1_downgrade capture.csv event 1 CORP\\carol@app01: "
        "NTLMv1 was negotiated; this is a downgrade from NTLMv2" in out
    )
    assert (
        "  [critical] ntlmv1_downgrade capture.jsonl event 1 CORP\\alice@fs01: "
        "NTLMv1 was negotiated; this is a downgrade from NTLMv2" in out
    )
    assert (
        "  [high] channel_binding_missing capture.csv event 1 CORP\\carol@app01: "
        "channel binding is not used; credentials can be relayed to another service" in out
    )
    assert (
        "  [high] channel_binding_missing capture.jsonl event 1 CORP\\alice@fs01: "
        "channel binding is not used; credentials can be relayed to another service" in out
    )
    assert (
        "  [high] unprotected_transport capture.csv event 1 CORP\\carol@app01: "
        "credentials are sent over smb without TLS" in out
    )
    assert (
        "  [medium] no_128bit_encryption capture.csv event 1 CORP\\carol@app01: "
        "NEGOTIATE_128 is not set; the session cannot use 128-bit encryption" in out
    )
    assert "Summary: 2 critical, 3 high, 1 medium, 0 low - 6 finding(s)" in out
    assert "capture.jsonl event 2" not in out

    assert main([str(jsonl), "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == 1
    assert payload["findings"] == [
        {
            "code": "ntlmv1_downgrade",
            "severity": "critical",
            "source": "capture.jsonl",
            "event": 1,
            "user": "alice",
            "domain": "CORP",
            "target": "fs01",
            "message": "NTLMv1 was negotiated; this is a downgrade from NTLMv2",
        },
        {
            "code": "channel_binding_missing",
            "severity": "high",
            "source": "capture.jsonl",
            "event": 1,
            "user": "alice",
            "domain": "CORP",
            "target": "fs01",
            "message": "channel binding is not used; credentials can be relayed to another service",
        },
    ]
    assert payload["summary"] == {"critical": 1, "high": 1, "medium": 0, "low": 0, "total": 2}


def test_cli_clean_and_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    clean = tmp_path / "clean.json"
    clean.write_text(
        '{"user": "bob", "domain": "CORP", "ntlm_version": "NTLMv2", "channel_binding": true, '
        '"transport": "smb", "tls": true}',
        encoding="utf-8",
    )
    assert main([str(clean)]) == 0
    assert capsys.readouterr().out.strip() == "No findings."
    clean_flags = tmp_path / "clean-flags.json"
    clean_flags.write_text(
        json.dumps(
            {
                "events": [
                    {
                        "user": "bob",
                        "flags": ["NTLM", "ESS", "SIGN", "SEAL", "128"],
                        "channel_binding": True,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert main([str(clean_flags)]) == 0
    assert capsys.readouterr().out.strip() == "No findings."
    bad = tmp_path / "bad.json"
    bad.write_text("{broken", encoding="utf-8")
    assert main([str(bad)]) == 2
    err = capsys.readouterr().err
    assert "ntlm-audit: error:" in err
    assert "invalid JSON" in err
    assert main([str(tmp_path / "missing.json")]) == 2
    assert "cannot read" in capsys.readouterr().err


def test_cli_input_override_and_version(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    table = tmp_path / "export.dat"
    table.write_text("user,ntlm_version\nalice,NTLMv1\n", encoding="utf-8")
    assert main([str(table), "--input", "csv"]) == 1
    out = capsys.readouterr().out
    assert (
        "  [critical] ntlmv1_downgrade export.dat event 1 alice: "
        "NTLMv1 was negotiated; this is a downgrade from NTLMv2" in out
    )
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ == "0.1.0"
    assert "ntlm-audit 0.1.0" in capsys.readouterr().out


def test_module_entry_point() -> None:
    root = Path(__file__).resolve().parent.parent
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    completed = subprocess.run(
        [sys.executable, "-m", "ntlm_audit", "--version"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert completed.returncode == 0
    assert "ntlm-audit 0.1.0" in completed.stdout
