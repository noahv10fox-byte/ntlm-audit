# Changelog

## [0.1.0] - 2026-12-16

### Added
- `ntlm-audit` command for exported NTLM authentication events in JSON, JSONL and CSV.
- Parsing of NTLM negotiate flags from names, aliases, hex or decimal bitmasks.
- Checks for NTLMv1 downgrade, LM authentication and LM responses, weak key
  strength, missing signing, sealing or 128-bit encryption, missing channel
  binding, credentials sent over insecure transports without TLS and
  anonymous logons.
- Text and JSON output with `schema_version` 1.
