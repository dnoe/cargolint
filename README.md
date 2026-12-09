# `r88lint`

Zero-dependency, zero-float (`int64` minor units) structural linter, mathematical checksum verifier, 3-digit BAI2 type code dictionary, and checksum-preserving PII redactor for **BAI2** and **SWIFT MT940** bank statements.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

* **Zero float arithmetic:** Every monetary value is parsed, summed, and audited strictly as `int64` minor units.
* **Exact `49`/`98`/`99` & `:60F:`/`:62F:` reconciliation:** Detects off-by-one-cent trailer mismatches, unclosed groups/accounts, missing `/` terminators, and `RC`/`RD` reversal sign errors.
* **Checksum-preserving PII redaction:** Masks account numbers, sender/receiver IDs, bank/customer references, and `Record 88`/`:86:` narratives deterministically while keeping column-80 limits and control totals 100% valid.
* **165+ BAI2 codes:** Built-in `explain` dictionary covering status (`010`–`079`), credit (`100`–`399`), debit (`400`–`699`), loan (`700`–`899`), and custom (`900`–`999`) codes.

> Looking for full `Record 88` / `:86:` bank-specific key-value extraction, ISO 20022 `camt.053.001.02/.08`, NACHA ACH normalization, or hosted JSON/CSV/NDJSON APIs? Visit **[record88.dev](https://record88.dev)**.

---

## Install

```bash
go install github.com/dnoe/r88lint/cmd/r88lint@latest
```

---

## CLI Usage

```bash
# Verify structural integrity and exact int64 checksums (exit 0 on pass, 1 on failure)
r88lint check statement.bai
r88lint check --json statement.sta

# Explain a 3-digit BAI2 type code (or list all standard codes)
r88lint explain 165
r88lint explain --list

# Deterministically scrub PII while preserving checksums and column-80 wraps
r88lint redact --format auto statement.bai | r88lint check -

# High-level structural summary (no transaction payloads or PII)
r88lint preview --json --format auto statement.bai
```

---

## Go Library

```go
import (
	"github.com/dnoe/r88lint/pkg/audit"
	"github.com/dnoe/r88lint/pkg/baicodes"
	"github.com/dnoe/r88lint/pkg/redact"
)
```

---

## Verification

```bash
go vet ./...
go test -count=1 -race -v ./...
```
