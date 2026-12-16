# ntlm-audit

Audit exported NTLM authentication events offline. Read JSON, JSONL or CSV
exports and report NTLMv1 downgrades, LM authentication and weak LM responses,
weak key strength, missing signing, sealing or 128-bit encryption, missing
channel binding, credentials sent over insecure transports without TLS and
anonymous logons.

## Install

```console
$ python -m pip install -e .
$ ntlm-audit --version
ntlm-audit 0.1.0
```

Python 3.10 or newer. Uses only the standard library.

## Usage

```console
$ ntlm-audit [--input auto|json|jsonl|csv] [--format text|json] FILE ...
```

Example with the included JSONL and CSV files:

```console
$ ntlm-audit examples/capture.jsonl examples/capture.csv
Findings:
  [critical] ntlmv1_downgrade capture.csv event 1 CORP\dave@app01: NTLMv1 was negotiated; this is a downgrade from NTLMv2
  [critical] ntlmv1_downgrade capture.jsonl event 1 CORP\alice@fileserver: NTLMv1 was negotiated; this is a downgrade from NTLMv2
  [high] channel_binding_missing capture.csv event 1 CORP\dave@app01: channel binding is not used; credentials can be relayed to another service
  [high] lm_response capture.csv event 1 CORP\dave@app01: an LM response is present; LM responses are weak and easy to crack
  [high] signing_missing capture.csv event 1 CORP\dave@app01: NTLM signing is not enabled; messages can be modified
  [high] unprotected_transport capture.csv event 1 CORP\dave@app01: credentials are sent over http without TLS
  [high] weak_key_strength capture.csv event 1 CORP\dave@app01: negotiated key strength is 56 bits; 128 bits is required
  [high] channel_binding_missing capture.jsonl event 1 CORP\alice@fileserver: channel binding is not used; credentials can be relayed to another service
  [high] lm_response capture.jsonl event 1 CORP\alice@fileserver: an LM response is present; LM responses are weak and easy to crack
  [high] unprotected_transport capture.jsonl event 1 CORP\alice@fileserver: credentials are sent over smb without TLS
  [high] weak_key_strength capture.jsonl event 1 CORP\alice@fileserver: negotiated key strength is 56 bits; 128 bits is required
  [high] channel_binding_missing capture.jsonl event 2 CORP\svc-backup@dc01: channel binding is not used; credentials can be relayed to another service
  [high] unprotected_transport capture.jsonl event 2 CORP\svc-backup@dc01: credentials are sent over ldap without TLS
  [high] unprotected_transport capture.jsonl event 3 CORP\bob@sql01: credentials are sent over smb without TLS
  [medium] no_128bit_encryption capture.csv event 1 CORP\dave@app01: NEGOTIATE_128 is not set; the session cannot use 128-bit encryption
  [medium] sealing_missing capture.csv event 1 CORP\dave@app01: NTLM sealing is not enabled; session traffic is not encrypted
  [medium] no_128bit_encryption capture.jsonl event 1 CORP\alice@fileserver: NEGOTIATE_128 is not set; the session cannot use 128-bit encryption
  [medium] sealing_missing capture.jsonl event 4 CORP\carol@web01: NTLM sealing is not enabled; session traffic is not encrypted

Summary: 2 critical, 12 high, 4 medium, 0 low - 18 finding(s)
```

The command exits with 1 because it found critical or high findings. Input
with no findings prints `No findings.` and exits 0. Findings are sorted by
severity, then by file name, event number and code.

`--format json` prints a document with `schema_version` 1, the `findings` list
and a `summary`. One finding object looks like this:

```json
{
  "code": "ntlmv1_downgrade",
  "severity": "critical",
  "source": "capture.csv",
  "event": 1,
  "user": "dave",
  "domain": "CORP",
  "target": "app01",
  "message": "NTLMv1 was negotiated; this is a downgrade from NTLMv2"
}
```

For the example files the summary is
`{"critical": 2, "high": 12, "medium": 4, "low": 0, "total": 18}`.

## Input formats

Each event can use these fields. Unknown fields are ignored.

| Field | Type | Meaning |
| --- | --- | --- |
| `user` | string | User name. If the field is present and empty, or `anonymous`, or `anonymous logon`, the event is an anonymous logon. |
| `domain` | string | User domain. |
| `workstation` | string | Client workstation. Stored only. |
| `target` | string | Target server. `server` is accepted as an alias. |
| `ntlm_version` | string | `NTLMv1`, `NTLMv1-ESS`, `v1`, `NTLMv2`, `NTLMv2-session`, `v2`, `LM` or `LMv1`. |
| `flags` | list, string or integer | Negotiate flags. |
| `signing` | boolean | Explicit signing state. Overrides the flags. |
| `sealing` | boolean | Explicit sealing state. Overrides the flags. |
| `channel_binding` | boolean | Channel binding (Extended Protection) state. |
| `transport` | string | Protocol, for example `smb`, `ldap`, `http`, `https` or `ldaps`. |
| `tls` | boolean | Set to true when the transport is protected by TLS. |
| `lm_response` | boolean | Set to true when an LM response is present. |
| `key_bits` | integer | Negotiated key strength in bits. |
| `timestamp` | string | Event time. Stored only. |

Booleans accept `true`/`false`, `1`/`0`, `yes`/`no`, `on`/`off`,
`enabled`/`disabled`, `present`/`missing`, `required`/`none` and
`supported`/`absent` (case-insensitive).

`flags` accepts an integer bitmask, a hex or decimal string, a list of flag
names, or names separated by `|`, `;`, `,` or spaces. Known names are the
standard `NEGOTIATE_*` names; short aliases are `SIGN`, `SEAL`, `NTLM`, `ESS`,
`EXTENDED_SESSION_SECURITY`, `TARGET_INFO`, `KEY_EXCH`, `ALWAYS_SIGN`, `LM_KEY`,
`UNICODE`, `OEM`, `128` and `56`.

### JSON

One of these shapes:

- A list of event objects.
- An object with an `events` list: `{"events": [{...}, ...]}`.
- One event object.

### JSONL

One event object per line. Blank lines are skipped. Event numbers count only
real events.

### CSV

The header must contain at least one event field name (case-insensitive).
Empty cells are treated as missing. Extra columns are ignored. A `user` column
with an empty cell marks an anonymous logon.

```csv
user,domain,target,ntlm_version,flags,channel_binding,tls,transport,lm_response,key_bits
dave,CORP,app01,NTLMv1,NEGOTIATE_NTLM|NEGOTIATE_56,false,,http,true,56
```

File format detection uses the `.json`, `.jsonl`, `.ndjson` and `.csv`
extensions and then the content. Use `--input` for other names.

## Checks

When `ntlm_version` is missing, the version comes from the flags: no
`NEGOTIATE_NTLM` gives LM, `NEGOTIATE_NTLM` without
`NEGOTIATE_EXTENDED_SESSIONSECURITY` gives NTLMv1, and with it gives NTLMv2.
Signing, sealing and 128-bit encryption checks use the explicit field when it
is present; otherwise they use the flags, and only when `NEGOTIATE_NTLM` is
set. Insecure transports are `ldap`, `http`, `smb`, `cifs`, `rpc`, `ftp`,
`telnet`, `imap`, `pop3`, `nntp` and `smtp`.

| Code | Severity | Condition |
| --- | --- | --- |
| `ntlmv1_downgrade` | critical | NTLMv1 was negotiated. |
| `lm_authentication` | critical | LM authentication was negotiated. |
| `lm_response` | high | An LM response is present. |
| `weak_key_strength` | high | `key_bits` is below 128. |
| `signing_missing` | high | NTLM signing is not enabled. |
| `sealing_missing` | medium | NTLM sealing is not enabled. |
| `no_128bit_encryption` | medium | `NEGOTIATE_128` is not set. |
| `channel_binding_missing` | high | `channel_binding` is false. |
| `unprotected_transport` | high | An insecure transport is used and `tls` is not true. |
| `anonymous_logon` | medium | The user field is present and empty or anonymous. |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | All files were read and have no critical or high findings. |
| `1` | At least one critical or high finding. |
| `2` | Unreadable file, invalid JSON, invalid CSV, invalid field value, unknown format or bad arguments. |

## Limits

- The tool reads exports only. It does not capture network traffic, contact a
  domain controller, decode NTLMSSP messages or verify message signatures.
- The checks use the fields and flags that the export provides. A missing
  field is not a finding, so an export without flags, `channel_binding` or
  `transport` produces fewer findings.
- Flag names map to the standard NTLMSSP bit values. Vendor-specific or
  non-standard bit names are rejected as unknown flags.
- Transport protection is taken from the `tls` field only. StartTLS upgrades
  and protocol-level signing are not inferred.
- An event without a `user` field is not reported as an anonymous logon. Only
  an empty or anonymous `user` value is reported.
- The rule table is static and heuristic. A reported finding shows a risky
  configuration in the export, not a confirmed compromise.
- JSON output uses `schema_version` 1; new keys may be added without removing
  or renaming existing keys.

## Development

```console
$ python -m pip install -e ".[dev]"
$ ruff check .
$ ruff format --check .
$ mypy src
$ pytest --cov=ntlm_audit --cov-fail-under=85
```

CI runs these checks with Python 3.10, 3.11 and 3.12 on branches and on `v*`
tags. The `Release` workflow checks the tag against `pyproject.toml`, builds
the wheel and sdist, and creates the GitHub release.

## License

MIT. See [LICENSE](LICENSE).
