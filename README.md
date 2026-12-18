# cargolint

[![CI](https://github.com/dnoe/cargolint/actions/workflows/ci.yml/badge.svg)](https://github.com/dnoe/cargolint/actions/workflows/ci.yml)

Zero-dependency Go library, CLI, and MCP server for **IATA Cargo-IMP** (`FWB`, `FHL`, `FSU`, `FFM`, `FFR`, `FFA`) and air-ops Type B (`MVT`, `LDM`, `UCM`) messages.

**[cargohook.dev](https://cargohook.dev)** (Live Cargo Workbench) · **[Protocol Docs](https://cargohook.dev/docs)** · **[LLMs.txt](https://cargohook.dev/llms.txt)**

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
brew install dnoe/tap/cargolint
# or
go install github.com/dnoe/cargolint/cmd/cargolint@latest
go install github.com/dnoe/cargolint/cmd/cargoconform@latest
```

## GitHub Action (Offline CI/CD)

Validate IATA Cargo-IMP (`FWB`, `FHL`, `FSU`, `FFM`, `MVT`) and Type B fixtures directly in GitHub Actions — **100% offline** in your runner with zero API keys and zero data egress:

```yaml
- name: Validate Cargo-IMP messages
  uses: dnoe/cargolint@v0
  with:
    files: |
      fixtures/**/*.imp
      fixtures/**/*.fwb
```

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `files` | Yes | — | Newline- or space-separated file paths, directories, or globs |
| `extra-args` | No | `""` | Additional flags passed to `cargolint check` |
| `version` | No | `"latest"` | Release tag to install (or `source` to build from the action checkout) |

The action emits inline PR file/line annotations (`::error` / `::warning`), writes a Markdown table to the GitHub Actions job summary, and exposes `checked` and `failed` outputs.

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

## Protocol Conformance Suite (E2E & Golden Tests)

`pkg/conformance` embeds golden IATA Cargo-IMP (`FWB/16`, `FWB/17`, `FHL/4`, `FSU/15`, `FFM/8`, `FFR/8`, `MVT`, `LDM`), SITA/ARINC Type B multi-line spools, namespace-prefixed Cargo-XML (`<rsm:Waybill>`), and IATA ONE Record JSON-LD fixtures (`pkg/conformance/testdata/`):

```sh
# 1. Offline golden conformance (runs automatically with go test ./..., zero network calls)
go run github.com/dnoe/cargolint/cmd/cargoconform@latest -offline

# 2. Public zero-auth E2E verification against live production (no API key required)
go run github.com/dnoe/cargolint/cmd/cargoconform@latest -url https://cargohook.dev
# or via go test:
CARGOHOOK_E2E_URL=https://cargohook.dev go test -v -run TestLiveConformance ./pkg/conformance

# 3. Full authenticated API E2E verification (with a Sandbox or live key, or against a staging/local instance)
CARGOHOOK_API_KEY="ch_test_..." \
  go run github.com/dnoe/cargolint/cmd/cargoconform@latest -url https://cargohook.dev
```

## Protocol Reference Guides (`cargohook.dev/docs`)

- [CargoHook vs. CHAMP Traxon & Descartes GLN](https://cargohook.dev/docs/cargohook-vs-champ-traxon-descartes-gln)
- [Airline AWB Prefixes & Mod-7 Check Digit Reference](https://cargohook.dev/docs/awb-prefixes-and-mod-7-check-digit)
- [IATA Special Handling Codes (`SHC`) Directory](https://cargohook.dev/docs/iata-special-handling-codes-shc)
- [IATA `FSU` Cargo Status & Discrepancy Codes](https://cargohook.dev/docs/iata-fsu-status-and-discrepancy-codes)
- [IATA `MVT` Aircraft Movement & Delay Codes](https://cargohook.dev/docs/iata-mvt-aircraft-movement-delay-codes)
- [EU ICS2 & US ACAS `FWB`/`FHL` Validation Rules](https://cargohook.dev/docs/eu-ics2-and-us-acas-fwb-fhl-validation)
- [Cargo-IMP to IATA Cargo-XML & ONE Record Migration](https://cargohook.dev/docs/cargo-imp-to-cargo-xml-and-one-record)
- [Complete Cargo Docs Index](https://cargohook.dev/docs) · [LLMs.txt](https://cargohook.dev/llms.txt)

## Free Local CLI & GitHub Action (`cargolint`) vs. Hosted API (`cargohook.dev`)

| Capability | `cargolint` (MIT CLI / Action / MCP, `$0`) | [`cargohook.dev`](https://cargohook.dev) Hosted API |
| --- | --- | --- |
| Best for | Offline Cargo-IMP / Type B validation, AWB Mod-7 checks, PII redaction, `dnoe/cargolint@v0` CI gating & `cargolint mcp` in editors | Production JSON extraction, Cargo-XML / ONE Record JSON-LD translation, and SMTP webhooks |
| Supported Transforms | Local linting (`check`), `explain`, `awb`, `fmt`, `redact`, offline GitHub Action | Strict Domain JSON (`/v1/parse`), bidirectional Cargo-XML <-> ONE Record (`/v1/convert`), 69-char Cargo-IMP `/v1/generate`, `@in.cargohook.dev` SMTP webhooks |
| Data Retention | 100% local offline | Volatile-RAM zero payload retention |
| Pricing & OEM Rights | `$0` (MIT open source) | `$0` Sandbox (250 units/mo); `$49/mo` (`$490/yr`) Starter (2,500 incl + `$0.008`); `$149/mo` Production (15,000 incl + `$0.005`); `$349/mo` Scale / OEM (75,000 incl + `$0.003`); `$0/yr` SaaS/OEM embedding |

## Composable Webhook Pipeline & Related Tools

When pairing `cargohook.dev` webhooks with downstream TMS, customs, or ERP systems, you can compose optional [isomerica.net](https://isomerica.net) pipeline mix-ins:

- **Webhook Pipeline Mix-Ins:** [sievehook.dev](https://sievehook.dev) / [`sievelint`](https://github.com/dnoe/sievelint) (exact-decimal filtering, deduplication & HMAC verification) · [maphook.dev](https://maphook.dev) / [`maplint`](https://github.com/dnoe/maplint) (deterministic JSON field mapping) · [spoolhook.dev](https://spoolhook.dev) / [`spoolctl`](https://github.com/dnoe/spoolctl) (durable buffering, rate-limited drain & DLQ replay)
- **Commerce & EDI:** [x12hook.dev](https://x12hook.dev) / [`x12lint`](https://github.com/dnoe/x12lint) (ANSI X12) · [edifacthook.dev](https://edifacthook.dev) / [`edifactlint`](https://github.com/dnoe/edifactlint) (UN/EDIFACT) · [cxmlhook.dev](https://cxmlhook.dev) / [`cxmllint`](https://github.com/dnoe/cxmllint) (cXML) · [zughook.dev](https://zughook.dev) (ZUGFeRD/Factur-X) · [ledeshook.dev](https://ledeshook.dev) / [`ledeslint`](https://github.com/dnoe/ledeslint) (LEDES legal billing) · [as2hook.dev](https://as2hook.dev) (AS2)
- **Fleet & Hardware:** [ocpphook.dev](https://ocpphook.dev) / [`ocpplint`](https://github.com/dnoe/ocpplint) (OCPP EV charging) · [gpshook.dev](https://gpshook.dev) / [`gpslint`](https://github.com/dnoe/gpslint) (GPS telematics) · [xerhook.dev](https://xerhook.dev) / [`xerlint`](https://github.com/dnoe/xerlint) (Primavera P6 XER)

## License

MIT — see [LICENSE](LICENSE).
