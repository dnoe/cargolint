# cargolint

[![CI](https://github.com/dnoe/cargolint/actions/workflows/ci.yml/badge.svg)](https://github.com/dnoe/cargolint/actions/workflows/ci.yml)

Zero-dependency Go library, CLI, and MCP server for **IATA Cargo-IMP** (`FWB`, `FHL`, `FSU`, `FFM`, `FFR`, `FFA`) and air-ops Type B (`MVT`, `LDM`, `UCM`) messages.

- **Offline linting (`check`):** Validates Type B framing, 69-char teletype line limits, AWB Mod-7 check digits, ULD IDs, `int64` weight & charge reconciliation, and **EU ICS2 / US ACAS readiness** (vague goods descriptions, HS-6, and `OCI` tags).
- **Offline encyclopedia (`explain` & `awb`):** Looks up 100+ airline AWB prefixes, `FSU` status/discrepancy codes, Special Handling Codes (SHC), ULD types, `OCI` codes, and `MVT` delay codes.
- **Mod-7-preserving redactor (`redact`):** Masks shipper/consignee/agent PII and monetary rates while keeping AWB check digits valid.
- **Formatter (`fmt`):** Normalizes line endings and wraps lines cleanly at 69 characters.
- **MCP server (`mcp`):** JSON-RPC 2.0 stdio server for AI coding and logistics agents.

For full **Domain JSON**, **IATA Cargo-XML (`XFWB`/`XFHL`/`XFSU`)**, **ONE Record JSON-LD**, Cargo-IMP generation, and hosted **SMTP-to-webhook** (`@in.cargohook.dev`), pair `cargolint` with **[cargohook.dev](https://cargohook.dev)**:

```sh
export CARGOHOOK_API_KEY="ch_live_..."
cargolint parse --api sample.fwb
cargolint convert --api --to xml sample.fwb
cargolint convert --api --to onerecord sample.fwb
cargolint generate --api payload.json
```

## Install

```sh
go install github.com/dnoe/cargolint/cmd/cargolint@latest
```

## Quickstart

```sh
cargolint check sample.fwb
cargolint check --json sample.fwb
cargolint awb 176-12345675
cargolint explain FDCA
cargolint redact sample.fwb | cargolint check -
cargolint mcp
```

## Testing & Fuzzing

```sh
go test -count=1 -race -cover ./...
go test -fuzz=FuzzParseEnvelope -fuzztime=10s ./pkg/cimp
go test -fuzz=FuzzRedact -fuzztime=10s ./pkg/cimp
go test -bench=. ./pkg/cimp
```

## License

MIT — see [LICENSE](LICENSE).
