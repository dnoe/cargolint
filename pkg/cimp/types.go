package cimp

// AWB represents a parsed IATA Air Waybill number and its Modulo-7 check digit validation.
type AWB struct {
	Prefix      string `json:"prefix"`
	Serial      string `json:"serial"`
	CheckDigit  string `json:"check_digit"`
	Formatted   string `json:"formatted"`
	AirlineName string `json:"airline_name,omitempty"`
	Valid       bool   `json:"valid"`
}

// TypeBHeader holds optional SITA/ARINC Type B addressing lines preceding the Cargo-IMP body.
type TypeBHeader struct {
	Priority        string   `json:"priority,omitempty"`
	Recipients      []string `json:"recipients,omitempty"`
	Origin          string   `json:"origin,omitempty"`
	OriginTimestamp string   `json:"origin_timestamp,omitempty"`
	RawLines        []Line   `json:"-"`
}

// Line represents a single logical Cargo-IMP / Type B line.
type Line struct {
	Number         int      `json:"number"`
	Raw            string   `json:"raw"`
	Section        string   `json:"section,omitempty"`
	Fields         []string `json:"fields,omitempty"`
	IsContinuation bool     `json:"is_continuation,omitempty"`
}

// Envelope holds the framed Cargo-IMP or operational Type B message.
type Envelope struct {
	Header      *TypeBHeader `json:"header,omitempty"`
	MessageType string       `json:"message_type"`
	Version     string       `json:"version,omitempty"`
	AWB         *AWB         `json:"awb,omitempty"`
	Lines       []Line       `json:"lines"`
}

// Diagnostic reports a validation error, warning, or informational finding.
type Diagnostic struct {
	Severity string `json:"severity"` // "error", "warning", "info"
	Code     string `json:"code"`
	Line     int    `json:"line,omitempty"`
	Message  string `json:"message"`
	Hint     string `json:"hint,omitempty"`
}

// CheckReport summarizes structural, mathematical, and regulatory lint results.
type CheckReport struct {
	OK               bool         `json:"ok"`
	MessageType      string       `json:"message_type"`
	Version          string       `json:"version,omitempty"`
	AWB              *AWB         `json:"awb,omitempty"`
	LineCount        int          `json:"line_count"`
	MaxLineLen       int          `json:"max_line_len"`
	WeightReconciled *bool        `json:"weight_reconciled,omitempty"`
	ChargeReconciled *bool        `json:"charge_reconciled,omitempty"`
	ICS2Ready        bool         `json:"ics2_ready"`
	Diagnostics      []Diagnostic `json:"diagnostics"`
}

// ExplainEntry describes an IATA Cargo-IMP code, prefix, SHC, ULD, or delay code.
type ExplainEntry struct {
	Category    string            `json:"category"`
	Code        string            `json:"code"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Extra       map[string]string `json:"extra,omitempty"`
}
