package redact_test

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/dnoe/r88lint/pkg/audit"
	"github.com/dnoe/r88lint/pkg/baicodes"
	"github.com/dnoe/r88lint/pkg/redact"
)

type canaryBAI2 struct {
	raw        string
	canaries   []string
	origLines  []string
	crlf       bool
	lineEnding string
}

func makeCanaryBAI2(rng *rand.Rand, id int) canaryBAI2 {
	crlf := rng.IntN(2) == 0
	le := "\n"
	if crlf {
		le = "\r\n"
	}
	snd := fmt.Sprintf("CNYSND%04d", id)
	rcv := fmt.Sprintf("CNYRCV%04d", id)
	org := fmt.Sprintf("CNYORG%04d", id)
	canaries := []string{snd, rcv, org}

	lines := []string{
		fmt.Sprintf("01,%s,%s,261208,0800,%03d,,,2/", snd, rcv, id%999),
	}
	nGroups := 1 + rng.IntN(2)
	var fileSum int64
	fileLines := 1

	ccys := []string{"USD", "EUR", "JPY", "KWD"}
	for g := 0; g < nGroups; g++ {
		ccy := ccys[rng.IntN(len(ccys))]
		lines = append(lines, fmt.Sprintf("02,%s,%s,1,261207,2359,%s,2/", rcv, org, ccy))
		groupLines := 1
		var groupSum int64

		nAccts := 1 + rng.IntN(3)
		for a := 0; a < nAccts; a++ {
			acct := fmt.Sprintf("990%03d%02d%02d", id, g, a)
			if a%2 == 1 {
				acct = fmt.Sprintf("Z%dQ%dW", g+1, a+1) // short non-hex canary for tight col-80 fitToken
			}
			canaries = append(canaries, acct)

			s1 := rng.Int64N(900_000) - 200_000
			s2 := rng.Int64N(900_000)
			acctSum := s1 + s2
			if a%2 == 1 {
				// 75-79 char 03 record to exercise fitToken under tight col-80.
				lines = append(lines, fmt.Sprintf("03,%s,%s,010,%d,,Z,015,%d,,Z,100,0,0,Z,400,0,0,Z/", acct, ccy, s1, s2))
			} else {
				lines = append(lines, fmt.Sprintf("03,%s,%s,010,%d,,Z,015,%d,,Z/", acct, ccy, s1, s2))
			}
			acctLines := 1

			nTx := 1 + rng.IntN(3)
			for tx := 0; tx < nTx; tx++ {
				amt := 100 + rng.Int64N(50_000)
				acctSum += amt
				br := fmt.Sprintf("BRK_%d_%d_%d", id, a, tx)
				cr := fmt.Sprintf("CRK_%d_%d_%d", id, a, tx)
				txt := fmt.Sprintf("COUNTERPARTY_%d_%d_%d", id, a, tx)
				narr := fmt.Sprintf("ORIG CO NAME=ALICE_SECRET_%d_%d_%d", id, a, tx)
				canaries = append(canaries, br, cr, txt, narr)
				lines = append(lines, fmt.Sprintf("16,165,%d,Z,%s,%s,%s/", amt, br, cr, txt))
				lines = append(lines, fmt.Sprintf("88,%s/", narr))
				acctLines += 2
			}
			acctLines++
			lines = append(lines, fmt.Sprintf("49,%d,%d/", acctSum, acctLines))
			groupSum += acctSum
			groupLines += acctLines
		}
		groupLines++
		lines = append(lines, fmt.Sprintf("98,%d,%d,%d/", groupSum, nAccts, groupLines))
		fileSum += groupSum
		fileLines += groupLines
	}
	fileLines++
	lines = append(lines, fmt.Sprintf("99,%d,%d,%d/", fileSum, nGroups, fileLines))

	raw := strings.Join(lines, le) + le
	if rng.IntN(4) == 0 {
		raw = "\xEF\xBB\xBF" + raw
	}
	return canaryBAI2{raw: raw, canaries: canaries, origLines: lines, crlf: crlf, lineEnding: le}
}

type canaryMT940 struct {
	raw        string
	canaries   []string
	crlf       bool
	lineEnding string
}

func makeCanaryMT940(rng *rand.Rand, id int) canaryMT940 {
	crlf := rng.IntN(2) == 0
	le := "\n"
	if crlf {
		le = "\r\n"
	}
	ccys := []string{"EUR", "USD", "JPY", "KWD"}
	pols := []string{"C", "D", "RC", "RD"}
	var canaries []string
	var lines []string

	nStmts := 1 + rng.IntN(2)
	swift := rng.IntN(2) == 0
	for s := 0; s < nStmts; s++ {
		ccy := ccys[rng.IntN(len(ccys))]
		decs := baicodes.CurrencyDecimals(ccy)
		if swift {
			lines = append(lines, fmt.Sprintf("{1:F01TESTBANKXXXX000000%04d}{4:", s+1))
		}
		ref20 := fmt.Sprintf("SECRET20_%d_%d", id, s)
		rel21 := fmt.Sprintf("SECRET21_%d_%d", id, s)
		iban := fmt.Sprintf("DE89SECRETIBAN%04d%d", id, s)
		canaries = append(canaries, ref20, rel21, iban)
		lines = append(lines, ":20:"+ref20)
		lines = append(lines, ":21:"+rel21)
		lines = append(lines, ":25:"+iban)

		openAmt := rng.Int64N(500_000) - 100_000
		openPol := "C"
		openMag := openAmt
		if openAmt < 0 {
			openPol = "D"
			openMag = -openAmt
		}
		fmtAmt := func(mag int64) string {
			out := strings.ReplaceAll(baicodes.FormatMinorUnits(mag, decs), ".", ",")
			if decs == 0 {
				out += ","
			}
			return out
		}
		lines = append(lines, fmt.Sprintf(":60F:%s261207%s%s", openPol, ccy, fmtAmt(openMag)))

		running := openAmt
		nTx := 1 + rng.IntN(4)
		for tx := 0; tx < nTx; tx++ {
			pol := pols[rng.IntN(len(pols))]
			mag := 100 + rng.Int64N(50_000)
			if pol == "D" || pol == "RC" {
				running -= mag
			} else {
				running += mag
			}
			refTail := fmt.Sprintf("PVT_REF_%d_%d_%d", id, s, tx)
			narr1 := fmt.Sprintf("BENEFICIARY_JANE_DOE_%d_%d_%d", id, s, tx)
			narr2 := fmt.Sprintf("/EREF/E2E_%d_%d_%d", id, s, tx)
			canaries = append(canaries, refTail, narr1, narr2)
			lines = append(lines, fmt.Sprintf(":61:2612081208%s%sNTRF%s", pol, fmtAmt(mag), refTail))
			lines = append(lines, ":86:"+narr1)
			lines = append(lines, narr2)
		}

		closePol := "C"
		closeMag := running
		if running < 0 {
			closePol = "D"
			closeMag = -running
		}
		lines = append(lines, fmt.Sprintf(":62F:%s261208%s%s", closePol, ccy, fmtAmt(closeMag)))
		if swift {
			lines = append(lines, "-}")
		}
	}

	raw := strings.Join(lines, le) + le
	if rng.IntN(4) == 0 {
		raw = "\xEF\xBB\xBF" + raw
	}
	return canaryMT940{raw: raw, canaries: canaries, crlf: crlf, lineEnding: le}
}

// TestPropertyRedactBAI2Invariants verifies determinism, seed sensitivity, zero canary leakage,
// exact checksum/count preservation, col-80 preservation, and line-ending preservation across 250 statements.
func TestPropertyRedactBAI2Invariants(t *testing.T) {
	rng := rand.New(rand.NewPCG(777, 165))
	for i := 0; i < 250; i++ {
		c := makeCanaryBAI2(rng, i+1)
		origRep, err := audit.AuditBAI2(strings.NewReader(c.raw))
		if err != nil || !origRep.Valid || !origRep.Reconciled {
			t.Fatalf("case %d invalid generator output: err=%v errs=%+v", i, err, origRep.Errors)
		}

		var outA1, outA2, outB bytes.Buffer
		if err := redact.RedactBAI2(strings.NewReader(c.raw), &outA1, redact.Options{Seed: "alpha"}); err != nil {
			t.Fatalf("case %d RedactBAI2 alpha1: %v", i, err)
		}
		if err := redact.RedactBAI2(strings.NewReader(c.raw), &outA2, redact.Options{Seed: "alpha"}); err != nil {
			t.Fatalf("case %d RedactBAI2 alpha2: %v", i, err)
		}
		if err := redact.RedactBAI2(strings.NewReader(c.raw), &outB, redact.Options{Seed: "beta"}); err != nil {
			t.Fatalf("case %d RedactBAI2 beta: %v", i, err)
		}

		if outA1.String() != outA2.String() {
			t.Fatalf("case %d non-deterministic redaction", i)
		}
		if outA1.String() == outB.String() {
			t.Fatalf("case %d different seeds produced identical output", i)
		}

		redStr := outA1.String()
		for _, canary := range c.canaries {
			if strings.Contains(redStr, canary) {
				t.Fatalf("case %d PII canary leaked: %q\n%s", i, canary, redStr)
			}
		}

		if c.crlf {
			if !strings.Contains(redStr, "\r\n") {
				t.Fatalf("case %d CRLF lost after redaction", i)
			}
		} else if strings.Contains(redStr, "\r\n") {
			t.Fatalf("case %d unexpected CRLF added to LF input", i)
		}

		normOut := strings.TrimRight(strings.ReplaceAll(redStr, "\r\n", "\n"), "\n")
		redLines := strings.Split(normOut, "\n")
		if len(redLines) != len(c.origLines) {
			t.Fatalf("case %d line count changed %d -> %d", i, len(c.origLines), len(redLines))
		}
		for li, origLn := range c.origLines {
			if len(origLn) <= 80 && len(redLines[li]) > 80 {
				t.Fatalf("case %d line %d grew past col-80 (%d -> %d): %s", i, li+1, len(origLn), len(redLines[li]), redLines[li])
			}
		}

		redRep, err := audit.AuditBAI2(bytes.NewReader(outA1.Bytes()))
		if err != nil || !redRep.Valid || !redRep.Reconciled {
			t.Fatalf("case %d redacted BAI2 failed audit: err=%v errs=%+v", i, err, redRep.Errors)
		}
		if !reflect.DeepEqual(origRep.Checks, redRep.Checks) {
			t.Fatalf("case %d Checks changed after redaction:\norig=%+v\nred =%+v", i, origRep.Checks, redRep.Checks)
		}
	}
}

// TestPropertyRedactMT940Invariants verifies determinism, seed sensitivity, zero canary leakage,
// exact reconciliation & Check equivalence, and line-ending preservation across 250 MT940 statements.
func TestPropertyRedactMT940Invariants(t *testing.T) {
	rng := rand.New(rand.NewPCG(777, 940))
	for i := 0; i < 250; i++ {
		c := makeCanaryMT940(rng, i+1)
		origRep, err := audit.AuditMT940(strings.NewReader(c.raw))
		if err != nil || !origRep.Valid || !origRep.Reconciled {
			t.Fatalf("case %d invalid MT940 generator output: err=%v errs=%+v", i, err, origRep.Errors)
		}

		var outA1, outA2, outB bytes.Buffer
		if err := redact.RedactMT940(strings.NewReader(c.raw), &outA1, redact.Options{Seed: "alpha"}); err != nil {
			t.Fatalf("case %d RedactMT940 alpha1: %v", i, err)
		}
		if err := redact.RedactMT940(strings.NewReader(c.raw), &outA2, redact.Options{Seed: "alpha"}); err != nil {
			t.Fatalf("case %d RedactMT940 alpha2: %v", i, err)
		}
		if err := redact.RedactMT940(strings.NewReader(c.raw), &outB, redact.Options{Seed: "beta"}); err != nil {
			t.Fatalf("case %d RedactMT940 beta: %v", i, err)
		}

		if outA1.String() != outA2.String() {
			t.Fatalf("case %d non-deterministic MT940 redaction", i)
		}
		if outA1.String() == outB.String() {
			t.Fatalf("case %d different seeds produced identical MT940 output", i)
		}

		redStr := outA1.String()
		for _, canary := range c.canaries {
			if strings.Contains(redStr, canary) {
				t.Fatalf("case %d MT940 canary leaked: %q\n%s", i, canary, redStr)
			}
		}

		if c.crlf {
			if !strings.Contains(redStr, "\r\n") {
				t.Fatalf("case %d CRLF lost in MT940 redaction", i)
			}
		} else if strings.Contains(redStr, "\r\n") {
			t.Fatalf("case %d unexpected CRLF in LF MT940 redaction", i)
		}

		redRep, err := audit.AuditMT940(bytes.NewReader(outA1.Bytes()))
		if err != nil || !redRep.Valid || !redRep.Reconciled {
			t.Fatalf("case %d redacted MT940 failed audit: err=%v errs=%+v", i, err, redRep.Errors)
		}
		if len(origRep.Checks) != len(redRep.Checks) {
			t.Fatalf("case %d MT940 Check count changed: %d vs %d", i, len(origRep.Checks), len(redRep.Checks))
		}
		for ci := range origRep.Checks {
			oc := origRep.Checks[ci]
			rc := redRep.Checks[ci]
			// Line numbers may decrease because multi-line :86: collapses to 1 line; all monetary/count fields must match.
			oc.Line = 0
			rc.Line = 0
			if !reflect.DeepEqual(oc, rc) {
				t.Fatalf("case %d MT940 Check[%d] changed after redaction:\norig=%+v\nred =%+v", i, ci, oc, rc)
			}
		}
	}
}

func TestConcurrentRedaction(t *testing.T) {
	rng := rand.New(rand.NewPCG(99, 100))
	b := makeCanaryBAI2(rng, 9001)
	m := makeCanaryMT940(rng, 9002)

	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var ob, om bytes.Buffer
			if err := redact.RedactBAI2(strings.NewReader(b.raw), &ob, redact.Options{Seed: "race"}); err != nil {
				t.Errorf("goroutine %d RedactBAI2: %v", id, err)
				return
			}
			if rb, err := audit.AuditBAI2(bytes.NewReader(ob.Bytes())); err != nil || !rb.Reconciled {
				t.Errorf("goroutine %d redacted BAI2 audit failed: %v %+v", id, err, rb)
				return
			}
			if err := redact.RedactMT940(strings.NewReader(m.raw), &om, redact.Options{Seed: "race"}); err != nil {
				t.Errorf("goroutine %d RedactMT940: %v", id, err)
				return
			}
			if rm, err := audit.AuditMT940(bytes.NewReader(om.Bytes())); err != nil || !rm.Reconciled {
				t.Errorf("goroutine %d redacted MT940 audit failed: %v %+v", id, err, rm)
				return
			}
		}(g)
	}
	wg.Wait()
}

func TestScaleRedactLargeStatements(t *testing.T) {
	var bai strings.Builder
	bai.WriteString("01,CANARY_SND_BIG,CANARY_RCV_BIG,261208,0800,001,,,2/\n")
	bai.WriteString("02,CANARY_RCV_BIG,CANARY_ORG_BIG,1,261207,2359,USD,2/\n")
	bai.WriteString("03,8877665544,USD,010,10000,,Z/\n")
	var sum int64 = 10000
	lines := 1
	for i := 0; i < 5000; i++ {
		sum += 250
		fmt.Fprintf(&bai, "16,165,250,Z,CANARY_BR_%d,CANARY_CR_%d,CANARY_TXT_%d/\n", i, i, i)
		lines++
	}
	lines++
	fmt.Fprintf(&bai, "49,%d,%d/\n", sum, lines)
	fmt.Fprintf(&bai, "98,%d,1,%d/\n", sum, lines+2)
	fmt.Fprintf(&bai, "99,%d,1,%d/\n", sum, lines+4)

	var baiOut bytes.Buffer
	if err := redact.RedactBAI2(strings.NewReader(bai.String()), &baiOut, redact.Options{Seed: "scale"}); err != nil {
		t.Fatalf("scale RedactBAI2: %v", err)
	}
	if strings.Contains(baiOut.String(), "CANARY_") {
		t.Fatalf("scale RedactBAI2 leaked CANARY_")
	}
	if rep, err := audit.AuditBAI2(bytes.NewReader(baiOut.Bytes())); err != nil || !rep.Valid || !rep.Reconciled || rep.TransactionCount != 5000 {
		t.Fatalf("scale RedactBAI2 failed re-audit: err=%v rep=%+v", err, rep)
	}

	var mt strings.Builder
	mt.WriteString(":20:CANARY_MT_20\n:25:DE89CANARYIBAN0000\n:60F:C261207EUR0,00\n")
	for i := 0; i < 3000; i++ {
		fmt.Fprintf(&mt, ":61:2612081208C10,00NTRFCANARYREF%d\n:86:CANARY_PERSON_%d\n", i, i)
	}
	mt.WriteString(":62F:C261208EUR30000,00\n")

	var mtOut bytes.Buffer
	if err := redact.RedactMT940(strings.NewReader(mt.String()), &mtOut, redact.Options{Seed: "scale"}); err != nil {
		t.Fatalf("scale RedactMT940: %v", err)
	}
	if strings.Contains(mtOut.String(), "CANARY") {
		t.Fatalf("scale RedactMT940 leaked CANARY")
	}
	if rep, err := audit.AuditMT940(bytes.NewReader(mtOut.Bytes())); err != nil || !rep.Valid || !rep.Reconciled || rep.TransactionCount != 3000 {
		t.Fatalf("scale RedactMT940 failed re-audit: err=%v rep=%+v", err, rep)
	}
}
