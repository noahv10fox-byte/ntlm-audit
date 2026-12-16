"""Audit exported NTLM authentication events from JSON, JSONL and CSV files offline."""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low")

NTLM_FLAGS: dict[str, int] = {
    "NEGOTIATE_UNICODE": 0x00000001,
    "NEGOTIATE_OEM": 0x00000002,
    "REQUEST_TARGET": 0x00000004,
    "NEGOTIATE_SIGN": 0x00000010,
    "NEGOTIATE_SEAL": 0x00000020,
    "NEGOTIATE_LM_KEY": 0x00000080,
    "NEGOTIATE_NTLM": 0x00000200,
    "NEGOTIATE_ALWAYS_SIGN": 0x00008000,
    "NEGOTIATE_EXTENDED_SESSIONSECURITY": 0x00080000,
    "NEGOTIATE_TARGET_INFO": 0x00800000,
    "NEGOTIATE_128": 0x20000000,
    "NEGOTIATE_KEY_EXCH": 0x40000000,
    "NEGOTIATE_56": 0x80000000,
}

FLAG_ALIASES: dict[str, str] = {
    "SIGN": "NEGOTIATE_SIGN",
    "SEAL": "NEGOTIATE_SEAL",
    "LM_KEY": "NEGOTIATE_LM_KEY",
    "NTLM": "NEGOTIATE_NTLM",
    "ALWAYS_SIGN": "NEGOTIATE_ALWAYS_SIGN",
    "ESS": "NEGOTIATE_EXTENDED_SESSIONSECURITY",
    "EXTENDED_SESSION_SECURITY": "NEGOTIATE_EXTENDED_SESSIONSECURITY",
    "TARGET_INFO": "NEGOTIATE_TARGET_INFO",
    "KEY_EXCH": "NEGOTIATE_KEY_EXCH",
    "UNICODE": "NEGOTIATE_UNICODE",
    "OEM": "NEGOTIATE_OEM",
    "128": "NEGOTIATE_128",
    "56": "NEGOTIATE_56",
}

VERSION_ALIASES: dict[str, str] = {
    "ntlmv1": "ntlmv1",
    "v1": "ntlmv1",
    "ntlmv1-ess": "ntlmv1",
    "ntlmv1_ess": "ntlmv1",
    "ntlmv2": "ntlmv2",
    "v2": "ntlmv2",
    "ntlmv2-session": "ntlmv2",
    "ntlmv2_session": "ntlmv2",
    "lm": "lm",
    "lmv1": "lm",
}

INSECURE_TRANSPORTS = frozenset(
    {"ldap", "http", "smb", "cifs", "rpc", "ftp", "telnet", "imap", "pop3", "nntp", "smtp"}
)
TRUE_WORDS = frozenset({"1", "true", "yes", "on", "enabled", "present", "required", "supported"})
FALSE_WORDS = frozenset({"0", "false", "no", "off", "disabled", "none", "missing", "absent"})
ANONYMOUS_USERS = frozenset({"anonymous", "anonymous logon"})
EVENT_FIELDS = frozenset(
    {
        "user",
        "domain",
        "workstation",
        "target",
        "server",
        "ntlm_version",
        "flags",
        "channel_binding",
        "signing",
        "sealing",
        "transport",
        "tls",
        "lm_response",
        "key_bits",
        "timestamp",
    }
)


class AuditError(ValueError):
    """The input cannot be read or parsed as a supported file."""


@dataclass(frozen=True)
class Event:
    source: str
    index: int
    user: str | None = None
    domain: str | None = None
    workstation: str | None = None
    target: str | None = None
    version: str | None = None
    flags: int | None = None
    channel_binding: bool | None = None
    signing: bool | None = None
    sealing: bool | None = None
    transport: str | None = None
    tls: bool | None = None
    lm_response: bool | None = None
    key_bits: int | None = None
    timestamp: str | None = None
    anonymous: bool = False


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    source: str
    event: int
    user: str | None
    domain: str | None
    target: str | None
    message: str

    def actor(self) -> str:
        if self.domain and self.user:
            return f"{self.domain}\\{self.user}"
        return self.user or self.domain or "unknown"

    def location(self) -> str:
        actor = self.actor()
        if self.target:
            actor = f"{actor}@{self.target}"
        return f"{self.source} event {self.event} {actor}"

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "severity": self.severity,
            "source": self.source,
            "event": self.event,
            "user": self.user,
            "domain": self.domain,
            "target": self.target,
            "message": self.message,
        }


def normalize_version(value: str, context: str = "event") -> str | None:
    """Map an exported NTLM version label to ntlmv1, ntlmv2 or lm."""
    key = value.strip().lower()
    if not key:
        return None
    if key not in VERSION_ALIASES:
        raise AuditError(f"{context}: unknown NTLM version {value!r}")
    return VERSION_ALIASES[key]


def parse_flags(value: object, context: str = "event") -> int | None:
    """Parse NTLM negotiate flags from a bitmask, hex string, name list or text."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise AuditError(f"{context}: invalid flags value")
    if isinstance(value, int):
        if value < 0:
            raise AuditError(f"{context}: flags must not be negative")
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            number = int(text, 0)
        except ValueError:
            number = None
        if number is not None:
            if number < 0:
                raise AuditError(f"{context}: flags must not be negative")
            return number
        bits = 0
        for raw in re.split(r"[|;,\s]+", text):
            name = raw.strip().upper().replace("-", "_")
            if not name:
                continue
            if name in FLAG_ALIASES:
                name = FLAG_ALIASES[name]
            if name not in NTLM_FLAGS:
                raise AuditError(f"{context}: unknown NTLM flag {raw.strip()!r}")
            bits |= NTLM_FLAGS[name]
        if not bits:
            raise AuditError(f"{context}: empty flags list")
        return bits
    if isinstance(value, list):
        bits = 0
        for item in value:
            if not isinstance(item, str) or not item.strip():
                raise AuditError(f"{context}: invalid flag entry {item!r}")
            name = item.strip().upper().replace("-", "_")
            if name in FLAG_ALIASES:
                name = FLAG_ALIASES[name]
            if name not in NTLM_FLAGS:
                raise AuditError(f"{context}: unknown NTLM flag {item.strip()!r}")
            bits |= NTLM_FLAGS[name]
        if not bits:
            raise AuditError(f"{context}: empty flags list")
        return bits
    raise AuditError(f"{context}: invalid flags value")


def _optional_text(value: object, field: str, context: str) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    raise AuditError(f"{context}: invalid {field} value {value!r}")


def _optional_bool(value: object, field: str, context: str) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value in (0, 1):
            return bool(value)
        raise AuditError(f"{context}: invalid {field} value {value!r}")
    if isinstance(value, str):
        word = value.strip().lower()
        if not word:
            return None
        if word in TRUE_WORDS:
            return True
        if word in FALSE_WORDS:
            return False
        raise AuditError(f"{context}: invalid {field} value {value!r}")
    raise AuditError(f"{context}: invalid {field} value {value!r}")


def _optional_int(value: object, field: str, context: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise AuditError(f"{context}: invalid {field} value {value!r}")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            number = int(text, 10)
        except ValueError:
            raise AuditError(f"{context}: invalid {field} value {value!r}") from None
    else:
        raise AuditError(f"{context}: invalid {field} value {value!r}")
    if number < 0:
        raise AuditError(f"{context}: {field} must not be negative")
    return number


def build_event(
    mapping: Mapping[str, object], source: str, index: int, context: str | None = None
) -> Event:
    """Build and validate one event from a mapping of field names to raw values."""
    ctx = context if context is not None else f"{source}: event {index}"
    lowered: dict[str, object] = {}
    for key, raw in mapping.items():
        lowered[str(key).strip().lower()] = raw
    if not any(key in EVENT_FIELDS for key in lowered):
        raise AuditError(f"{ctx}: event has no recognized fields")
    raw_version = _optional_text(lowered.get("ntlm_version"), "ntlm_version", ctx)
    version = normalize_version(raw_version, ctx) if raw_version is not None else None
    target = _optional_text(lowered.get("target"), "target", ctx) or _optional_text(
        lowered.get("server"), "server", ctx
    )
    transport = _optional_text(lowered.get("transport"), "transport", ctx)
    if transport is not None:
        transport = transport.lower()
    user = _optional_text(lowered.get("user"), "user", ctx)
    anonymous = "user" in lowered and (user is None or user.lower() in ANONYMOUS_USERS)
    return Event(
        source=source,
        index=index,
        user=user,
        domain=_optional_text(lowered.get("domain"), "domain", ctx),
        workstation=_optional_text(lowered.get("workstation"), "workstation", ctx),
        target=target,
        version=version,
        flags=parse_flags(lowered.get("flags"), ctx),
        channel_binding=_optional_bool(lowered.get("channel_binding"), "channel_binding", ctx),
        signing=_optional_bool(lowered.get("signing"), "signing", ctx),
        sealing=_optional_bool(lowered.get("sealing"), "sealing", ctx),
        transport=transport,
        tls=_optional_bool(lowered.get("tls"), "tls", ctx),
        lm_response=_optional_bool(lowered.get("lm_response"), "lm_response", ctx),
        key_bits=_optional_int(lowered.get("key_bits"), "key_bits", ctx),
        timestamp=_optional_text(lowered.get("timestamp"), "timestamp", ctx),
        anonymous=anonymous,
    )


def parse_events_json(text: str, source: str) -> list[Event]:
    """Parse one event object, a list of events or an object with an events list."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AuditError(f"{source}: invalid JSON: {exc.msg}") from exc
    if isinstance(data, Mapping) and "events" in data:
        raw_items = data["events"]
        if not isinstance(raw_items, list):
            raise AuditError(f"{source}: 'events' must be a list")
        items: list[object] = raw_items
    elif isinstance(data, list):
        items = data
    elif isinstance(data, Mapping):
        items = [data]
    else:
        raise AuditError(f"{source}: cannot find NTLM events")
    events: list[Event] = []
    for number, item in enumerate(items, start=1):
        context = f"{source}: event {number}"
        if not isinstance(item, Mapping):
            raise AuditError(f"{context}: event is not an object")
        events.append(build_event(item, source, number, context))
    return events


def parse_events_jsonl(text: str, source: str) -> list[Event]:
    """Parse one JSON event object per line. Blank lines are skipped."""
    events: list[Event] = []
    number = 0
    for line_number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise AuditError(f"{source}: invalid JSON on line {line_number}: {exc.msg}") from exc
        if not isinstance(item, Mapping):
            raise AuditError(f"{source}: line {line_number} is not an object")
        number += 1
        context = f"{source}: event {number} (line {line_number})"
        events.append(build_event(item, source, number, context))
    return events


def parse_events_csv(text: str, source: str) -> list[Event]:
    """Parse CSV rows with a header that uses event field names."""
    reader = csv.reader(io.StringIO(text))
    header: list[str] | None = None
    events: list[Event] = []
    number = 0
    for row in reader:
        if not row or not any(cell.strip() for cell in row):
            continue
        if header is None:
            header = [cell.strip().lower() for cell in row]
            if not any(column in EVENT_FIELDS for column in header):
                raise AuditError(f"{source}: CSV needs a header with at least one event column")
            continue
        mapping: dict[str, object] = {}
        for position, column in enumerate(header):
            if column and position < len(row):
                mapping[column] = row[position]
        number += 1
        events.append(build_event(mapping, source, number, f"{source}: event {number}"))
    if header is None:
        raise AuditError(f"{source}: empty CSV")
    return events


def detect_format(source: str, text: str) -> str:
    """Detect json, jsonl or csv from the file extension and then from the content."""
    suffix = Path(source).suffix.lower()
    if suffix in (".jsonl", ".ndjson"):
        return "jsonl"
    if suffix == ".json":
        return "json"
    if suffix == ".csv":
        return "csv"
    stripped = text.strip()
    if not stripped:
        raise AuditError(f"{source}: cannot detect format of empty file")
    if stripped.startswith(("[", "{")):
        lines = [line.strip() for line in stripped.splitlines() if line.strip()]
        if len(lines) > 1 and all(line.startswith("{") for line in lines):
            try:
                for line in lines:
                    json.loads(line)
            except json.JSONDecodeError:
                pass
            else:
                return "jsonl"
        return "json"
    return "csv"


def resolve_version(event: Event) -> str | None:
    """Return ntlmv1, ntlmv2, lm or None from the explicit version or negotiate flags."""
    if event.version is not None:
        return event.version
    if event.flags is None:
        return None
    if not event.flags & NTLM_FLAGS["NEGOTIATE_NTLM"]:
        return "lm"
    if event.flags & NTLM_FLAGS["NEGOTIATE_EXTENDED_SESSIONSECURITY"]:
        return "ntlmv2"
    return "ntlmv1"


def _effective_flag(event: Event, explicit: bool | None, flag: str) -> bool | None:
    if explicit is not None:
        return explicit
    if event.flags is None or not event.flags & NTLM_FLAGS["NEGOTIATE_NTLM"]:
        return None
    return bool(event.flags & NTLM_FLAGS[flag])


def audit_event(event: Event) -> list[Finding]:
    """Run every check on one event and return the findings in rule order."""
    findings: list[Finding] = []

    def add(code: str, severity: str, message: str) -> None:
        findings.append(
            Finding(
                code,
                severity,
                event.source,
                event.index,
                event.user,
                event.domain,
                event.target,
                message,
            )
        )

    version = resolve_version(event)
    if version == "ntlmv1":
        add(
            "ntlmv1_downgrade", "critical", "NTLMv1 was negotiated; this is a downgrade from NTLMv2"
        )
    elif version == "lm":
        add(
            "lm_authentication",
            "critical",
            "LM authentication was negotiated; the LM response is weak and easy to crack",
        )
    if event.lm_response:
        add(
            "lm_response",
            "high",
            "an LM response is present; LM responses are weak and easy to crack",
        )
    if event.key_bits is not None and event.key_bits < 128:
        add(
            "weak_key_strength",
            "high",
            f"negotiated key strength is {event.key_bits} bits; 128 bits is required",
        )
    if _effective_flag(event, event.signing, "NEGOTIATE_SIGN") is False:
        add("signing_missing", "high", "NTLM signing is not enabled; messages can be modified")
    if _effective_flag(event, event.sealing, "NEGOTIATE_SEAL") is False:
        add(
            "sealing_missing",
            "medium",
            "NTLM sealing is not enabled; session traffic is not encrypted",
        )
    if _effective_flag(event, None, "NEGOTIATE_128") is False:
        add(
            "no_128bit_encryption",
            "medium",
            "NEGOTIATE_128 is not set; the session cannot use 128-bit encryption",
        )
    if event.channel_binding is False:
        add(
            "channel_binding_missing",
            "high",
            "channel binding is not used; credentials can be relayed to another service",
        )
    if (
        event.transport is not None
        and event.transport in INSECURE_TRANSPORTS
        and event.tls is not True
    ):
        add(
            "unprotected_transport",
            "high",
            f"credentials are sent over {event.transport} without TLS",
        )
    if event.anonymous:
        add("anonymous_logon", "medium", "the user name is empty or anonymous")
    return findings


def audit_events(events: Sequence[Event]) -> list[Finding]:
    """Run every check on all events."""
    findings: list[Finding] = []
    for event in events:
        findings.extend(audit_event(event))
    return findings


def audit_text(text: str, fmt: str, source: str = "<input>") -> list[Finding]:
    """Parse text in the given format and audit the events."""
    if fmt == "json":
        events = parse_events_json(text, source)
    elif fmt == "jsonl":
        events = parse_events_jsonl(text, source)
    elif fmt == "csv":
        events = parse_events_csv(text, source)
    else:
        raise AuditError(f"{source}: unknown input format {fmt!r}")
    return audit_events(events)


def audit_file(path: str, fmt: str = "auto") -> list[Finding]:
    """Read a file, detect its format when needed and audit its events."""
    name = Path(path).name
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AuditError(f"cannot read {path}: {exc}") from exc
    selected = detect_format(name, text) if fmt == "auto" else fmt
    return audit_text(text, selected, name)
