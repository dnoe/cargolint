package conformance

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"path"
	"sort"
	"strconv"
	"strings"
)

const (
	maxJSONNumberLen = 256
	maxJSONNumberExp = 1000
)

// CorpusFS embeds all golden inputs and expected outputs for offline, live public,
// live authenticated API, and in-process SMTP conformance verification.
//
//go:embed all:testdata
var CorpusFS embed.FS

// GoldenCase holds a single Cargo-IMP or operational Type B input and its expected outputs.
type GoldenCase struct {
	Name            string
	InputIMP        []byte
	ExpectedCheck   []byte
	ExpectedMessage []byte
	ExpectedXML     []byte
	ExpectedONE     []byte
	ExpectedGenIMP  []byte
}

// BatchSummary describes expected split/parse output for a multi-message Type B spool.
type BatchSummary struct {
	Count        int      `json:"count"`
	MessageTypes []string `json:"message_types"`
	AWBs         []string `json:"awbs"`
}

// BatchCase holds a multi-message digest input and expected summary.
type BatchCase struct {
	Name     string
	InputIMP []byte
	Expected BatchSummary
}

// ConvertCase holds a Cargo-XML or ONE Record JSON-LD input and expected conversion targets.
type ConvertCase struct {
	Name            string
	InputXML        []byte
	InputONERecord  []byte
	ExpectedMessage []byte
	ExpectedIMP     []byte
	ExpectedXML     []byte
	ExpectedONE     []byte
}

// AWBCase holds a single AWB Modulo-7 validation vector.
type AWBCase struct {
	Name               string `json:"name"`
	Input              string `json:"input"`
	Valid              bool   `json:"valid"`
	Formatted          string `json:"formatted"`
	ExpectedCheckDigit string `json:"expected_check_digit"`
	AirlineName        string `json:"airline_name"`
	ExpectError        bool   `json:"expect_error,omitempty"`
}

// Corpus contains the full loaded golden suite.
type Corpus struct {
	Cases        []GoldenCase
	BatchCases   []BatchSummaryCase
	ConvertCases []ConvertCase
	AWBCases     []AWBCase
	XXEDoctype   []byte
	MalformedIMP []byte
}

// BatchSummaryCase aliases BatchCase for clean exports.
type BatchSummaryCase = BatchCase

// LoadCorpus loads golden fixtures from fsys (defaulting to the embedded CorpusFS when nil).
func LoadCorpus(fsys fs.FS) (*Corpus, error) {
	if fsys == nil {
		fsys = CorpusFS
	}
	c := &Corpus{}

	caseDirs, err := sortedSubdirs(fsys, "testdata/cases")
	if err != nil {
		return nil, err
	}
	for _, name := range caseDirs {
		dir := path.Join("testdata/cases", name)
		inp, err := fs.ReadFile(fsys, path.Join(dir, "input.imp"))
		if err != nil {
			return nil, fmt.Errorf("read %s/input.imp: %w", dir, err)
		}
		gc := GoldenCase{Name: name, InputIMP: inp}
		gc.ExpectedCheck = readOptional(fsys, path.Join(dir, "expected.check.json"))
		gc.ExpectedMessage = readOptional(fsys, path.Join(dir, "expected.message.json"))
		gc.ExpectedXML = readOptional(fsys, path.Join(dir, "expected.xml"))
		gc.ExpectedONE = readOptional(fsys, path.Join(dir, "expected.onerecord.json"))
		gc.ExpectedGenIMP = readOptional(fsys, path.Join(dir, "expected.generated.imp"))
		c.Cases = append(c.Cases, gc)
	}

	batchDirs, err := sortedSubdirs(fsys, "testdata/batch")
	if err != nil {
		return nil, err
	}
	for _, name := range batchDirs {
		dir := path.Join("testdata/batch", name)
		inp, err := fs.ReadFile(fsys, path.Join(dir, "input.imp"))
		if err != nil {
			return nil, fmt.Errorf("read %s/input.imp: %w", dir, err)
		}
		sumRaw, err := fs.ReadFile(fsys, path.Join(dir, "expected.summary.json"))
		if err != nil {
			return nil, fmt.Errorf("read %s/expected.summary.json: %w", dir, err)
		}
		var sum BatchSummary
		if err := json.Unmarshal(sumRaw, &sum); err != nil {
			return nil, fmt.Errorf("parse %s/expected.summary.json: %w", dir, err)
		}
		c.BatchCases = append(c.BatchCases, BatchCase{
			Name:     name,
			InputIMP: inp,
			Expected: sum,
		})
	}

	convDirs, err := sortedSubdirs(fsys, "testdata/convert")
	if err != nil {
		return nil, err
	}
	for _, name := range convDirs {
		dir := path.Join("testdata/convert", name)
		cc := ConvertCase{
			Name:            name,
			InputXML:        readOptional(fsys, path.Join(dir, "input.xml")),
			InputONERecord:  readOptional(fsys, path.Join(dir, "input.onerecord.json")),
			ExpectedMessage: readOptional(fsys, path.Join(dir, "expected.message.json")),
			ExpectedIMP:     readOptional(fsys, path.Join(dir, "expected.imp")),
			ExpectedXML:     readOptional(fsys, path.Join(dir, "expected.xml")),
			ExpectedONE:     readOptional(fsys, path.Join(dir, "expected.onerecord.json")),
		}
		c.ConvertCases = append(c.ConvertCases, cc)
	}

	awbRaw, err := fs.ReadFile(fsys, "testdata/awb/cases.json")
	if err != nil {
		return nil, fmt.Errorf("read testdata/awb/cases.json: %w", err)
	}
	if err := json.Unmarshal(awbRaw, &c.AWBCases); err != nil {
		return nil, fmt.Errorf("parse testdata/awb/cases.json: %w", err)
	}

	c.XXEDoctype = readOptional(fsys, "testdata/errors/01_xxe_doctype.xml")
	c.MalformedIMP = readOptional(fsys, "testdata/errors/02_malformed.imp")
	return c, nil
}

func sortedSubdirs(fsys fs.FS, root string) ([]string, error) {
	entries, err := fs.ReadDir(fsys, root)
	if err != nil {
		return nil, fmt.Errorf("readdir %s: %w", root, err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

func readOptional(fsys fs.FS, p string) []byte {
	b, err := fs.ReadFile(fsys, p)
	if err != nil {
		return nil
	}
	return b
}

// CanonicalJSON formats raw JSON with deterministic 2-space indentation and trailing newline
// while preserving exact numeric representations via UseNumber.
func CanonicalJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CompareJSON strictly compares two JSON documents with UseNumber() type fidelity and
// exact math/big.Rat comparison for json.Number values (so 320.5 == 320.50, while "320.5" != 320.5).
func CompareJSON(expected, actual []byte) error {
	expVal, err := decodeJSONExact(expected)
	if err != nil {
		return fmt.Errorf("decode expected json: %w", err)
	}
	actVal, err := decodeJSONExact(actual)
	if err != nil {
		return fmt.Errorf("decode actual json: %w", err)
	}
	return compareJSONValue("$", expVal, actVal)
}

func decodeJSONExact(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("trailing data after JSON value")
		}
		return nil, fmt.Errorf("trailing data after JSON value: %w", err)
	}
	return v, nil
}

func parseBoundedRat(n json.Number) (*big.Rat, bool) {
	s := n.String()
	if len(s) == 0 || len(s) > maxJSONNumberLen {
		return nil, false
	}
	if idx := strings.IndexAny(s, "eE"); idx >= 0 {
		expStr := s[idx+1:]
		exp, err := strconv.Atoi(expStr)
		if err != nil || exp > maxJSONNumberExp || exp < -maxJSONNumberExp {
			return nil, false
		}
	}
	return new(big.Rat).SetString(s)
}

func compareJSONValue(p string, exp, act any) error {
	if exp == nil && act == nil {
		return nil
	}
	if exp == nil || act == nil {
		return fmt.Errorf("%s: want %v, got %v", p, exp, act)
	}

	switch ev := exp.(type) {
	case map[string]any:
		av, ok := act.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: want object, got %T (%v)", p, act, act)
		}
		for k, subExp := range ev {
			subAct, exists := av[k]
			if !exists {
				return fmt.Errorf("%s.%s: missing expected key", p, k)
			}
			if err := compareJSONValue(p+"."+k, subExp, subAct); err != nil {
				return err
			}
		}
		for k, subAct := range av {
			if _, exists := ev[k]; !exists {
				return fmt.Errorf("%s.%s: unexpected key (value=%v)", p, k, subAct)
			}
		}
		return nil

	case []any:
		av, ok := act.([]any)
		if !ok {
			return fmt.Errorf("%s: want array, got %T (%v)", p, act, act)
		}
		if len(ev) != len(av) {
			return fmt.Errorf("%s: array length want %d, got %d", p, len(ev), len(av))
		}
		for i := range ev {
			if err := compareJSONValue(fmt.Sprintf("%s[%d]", p, i), ev[i], av[i]); err != nil {
				return err
			}
		}
		return nil

	case json.Number:
		av, ok := act.(json.Number)
		if !ok {
			return fmt.Errorf("%s: want json.Number (%s), got %T (%v)", p, ev.String(), act, act)
		}
		if len(ev.String()) > maxJSONNumberLen || len(av.String()) > maxJSONNumberLen {
			return fmt.Errorf("%s: JSON number exceeds max length (%d)", p, maxJSONNumberLen)
		}
		er, okE := parseBoundedRat(ev)
		ar, okA := parseBoundedRat(av)
		if !okE || !okA {
			if ev.String() != av.String() {
				return fmt.Errorf("%s: want %s, got %s", p, ev.String(), av.String())
			}
			return nil
		}
		if er.Cmp(ar) != 0 {
			return fmt.Errorf("%s: want %s, got %s", p, ev.String(), av.String())
		}
		return nil

	case string:
		av, ok := act.(string)
		if !ok {
			return fmt.Errorf("%s: want string (%q), got %T (%v)", p, ev, act, act)
		}
		if ev != av {
			return fmt.Errorf("%s: want %q, got %q", p, ev, av)
		}
		return nil

	case bool:
		av, ok := act.(bool)
		if !ok {
			return fmt.Errorf("%s: want bool (%v), got %T (%v)", p, ev, act, act)
		}
		if ev != av {
			return fmt.Errorf("%s: want %v, got %v", p, ev, av)
		}
		return nil

	default:
		return fmt.Errorf("%s: unsupported JSON type %T", p, exp)
	}
}

// CompareText compares text payloads with CRLF normalized to LF and trailing whitespace trimmed.
func CompareText(expected, actual []byte) error {
	norm := func(b []byte) string {
		s := strings.ReplaceAll(string(b), "\r\n", "\n")
		return strings.TrimSpace(s)
	}
	e := norm(expected)
	a := norm(actual)
	if e == a {
		return nil
	}
	el := strings.Split(e, "\n")
	al := strings.Split(a, "\n")
	maxL := len(el)
	if len(al) > maxL {
		maxL = len(al)
	}
	for i := 0; i < maxL; i++ {
		var es, as string
		if i < len(el) {
			es = el[i]
		}
		if i < len(al) {
			as = al[i]
		}
		if es != as {
			return fmt.Errorf("line %d differs:\n  want: %q\n  got:  %q", i+1, es, as)
		}
	}
	return fmt.Errorf("text mismatch (want %d bytes, got %d bytes)", len(e), len(a))
}
