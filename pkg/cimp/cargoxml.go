package cimp

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	maxCargoXMLDepth  = 32
	maxCargoXMLTokens = 65536
	maxXMLPrologBytes = 64 * 1024
)

var (
	// ErrXMLBombRejected is returned when DOCTYPE or ENTITY declarations appear in Cargo-XML input.
	ErrXMLBombRejected = errors.New("ERR_XML_DOCTYPE_FORBIDDEN: DOCTYPE and ENTITY declarations are rejected")
	// ErrXMLDepthExceeded is returned when XML nesting depth exceeds maxCargoXMLDepth.
	ErrXMLDepthExceeded = errors.New("ERR_XML_DEPTH_EXCEEDED: XML element nesting exceeds depth limit")
	// ErrXMLComplexityExceeded is returned when an XML document exceeds maxCargoXMLTokens.
	ErrXMLComplexityExceeded = errors.New("ERR_XML_COMPLEXITY_EXCEEDED: XML document exceeds token limit")
)

// IsCargoXML reports whether raw starts with '<' after stripping an optional UTF-8 BOM and whitespace.
func IsCargoXML(raw []byte) bool {
	trim := bytes.TrimSpace(raw)
	trim = bytes.TrimPrefix(trim, []byte{0xEF, 0xBB, 0xBF})
	trim = bytes.TrimSpace(trim)
	return bytes.HasPrefix(trim, []byte("<"))
}

func containsFoldASCII(haystack []byte, needle string) bool {
	n := len(needle)
	if n == 0 {
		return true
	}
	if len(haystack) < n {
		return false
	}
	for i := 0; i <= len(haystack)-n; i++ {
		match := true
		for j := 0; j < n; j++ {
			b := haystack[i+j]
			c := needle[j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if b != c {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func isValidIATAStation(s string) bool {
	s = strings.ToUpper(strings.TrimSpace(s))
	if len(s) != 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		c := s[i]
		if c < 'A' || c > 'Z' {
			return false
		}
	}
	return true
}

func hasHS6Digits(s string) bool {
	digits := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			digits++
		}
	}
	return digits >= 6
}

// SplitCargoXMLBounded splits concatenated Cargo-XML documents (sequential root elements or
// multiple <?xml ...?> prologs) into individual document slices, capped at maxDocs.
// It rejects DOCTYPE/ENTITY declarations immediately and enforces nesting depth limits.
func SplitCargoXMLBounded(raw []byte, maxDocs int) ([][]byte, error) {
	if maxDocs <= 0 {
		maxDocs = MaxBatchMessages
	}
	trimmed := bytes.TrimPrefix(bytes.TrimSpace(raw), []byte{0xEF, 0xBB, 0xBF})
	trimmed = bytes.TrimSpace(trimmed)
	if len(trimmed) == 0 {
		return nil, nil
	}
	prolog := trimmed[:min(len(trimmed), maxXMLPrologBytes)]
	if containsFoldASCII(prolog, "<!DOCTYPE") || containsFoldASCII(prolog, "<!ENTITY") {
		return nil, ErrXMLBombRejected
	}

	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	dec.Strict = true
	dec.Entity = map[string]string{}

	var docs [][]byte
	docStart := -1
	depth := 0
	tokens := 0
	sawRoot := false

	for {
		tokStart := int(dec.InputOffset())
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid Cargo-XML: %w", err)
		}
		tokens++
		maxTotalTokens := maxCargoXMLTokens * 4
		if maxDocs < 4 {
			maxTotalTokens = maxCargoXMLTokens * maxDocs
		}
		if tokens > maxTotalTokens {
			return nil, ErrXMLComplexityExceeded
		}
		switch t := tok.(type) {
		case xml.Directive:
			if containsFoldASCII(t, "DOCTYPE") || containsFoldASCII(t, "ENTITY") {
				return nil, ErrXMLBombRejected
			}
		case xml.ProcInst:
			if depth == 0 && docStart == -1 && strings.EqualFold(t.Target, "xml") {
				docStart = tokStart
			}
		case xml.StartElement:
			if depth == 0 {
				if docStart == -1 {
					docStart = tokStart
				}
				sawRoot = true
			}
			depth++
			if depth > maxCargoXMLDepth {
				return nil, fmt.Errorf("%w (%d)", ErrXMLDepthExceeded, maxCargoXMLDepth)
			}
		case xml.EndElement:
			depth--
			if depth < 0 {
				return nil, errors.New("invalid Cargo-XML: unexpected closing tag")
			}
			if depth == 0 && sawRoot {
				end := int(dec.InputOffset())
				if len(docs) >= maxDocs {
					return nil, ErrBatchLimitExceeded
				}
				docs = append(docs, bytes.TrimSpace(trimmed[docStart:end]))
				docStart = -1
				sawRoot = false
			}
		}
	}
	if depth != 0 {
		return nil, errors.New("invalid Cargo-XML: unclosed root element")
	}
	if len(docs) == 0 {
		return nil, errors.New("invalid Cargo-XML: no root element found")
	}
	return docs, nil
}

// CheckCargoXML performs offline XXE-safe linting on IATA Cargo-XML messages
// (Waybill/XFWB, HouseManifest/XFHL, HouseWaybill/XFZB, StatusMessage/XFSU).
func CheckCargoXML(raw []byte) (*CheckReport, error) {
	trimmed := bytes.TrimPrefix(bytes.TrimSpace(raw), []byte{0xEF, 0xBB, 0xBF})
	trimmed = bytes.TrimSpace(trimmed)
	if len(trimmed) == 0 {
		return nil, errors.New("empty Cargo-XML input")
	}
	prolog := trimmed[:min(len(trimmed), maxXMLPrologBytes)]
	if containsFoldASCII(prolog, "<!DOCTYPE") || containsFoldASCII(prolog, "<!ENTITY") {
		return nil, ErrXMLBombRejected
	}

	lines := strings.Split(strings.ReplaceAll(string(trimmed), "\r\n", "\n"), "\n")
	maxLineLen := 0
	for _, ln := range lines {
		if len(ln) > maxLineLen {
			maxLineLen = len(ln)
		}
	}

	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	dec.Strict = true
	dec.Entity = map[string]string{}

	var (
		stack            []string
		tokens           int
		rootLocal        string
		msgType          string
		version          string
		awbCandidates    []string
		stations         []string
		shcCodes         []string
		statusCodes      []string
		discCodes        []string
		hasShipperName   bool
		hasConsigneeName bool
		hasHS6           bool
		hasOCI           bool
		curEventOpen     bool
	)

	pathEnds := func(parts ...string) bool {
		if len(stack) < len(parts) {
			return false
		}
		off := len(stack) - len(parts)
		for i, p := range parts {
			if stack[off+i] != p {
				return false
			}
		}
		return true
	}

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid Cargo-XML: %w", err)
		}
		tokens++
		if tokens > maxCargoXMLTokens {
			return nil, fmt.Errorf("%w (max %d tokens)", ErrXMLComplexityExceeded, maxCargoXMLTokens)
		}
		switch t := tok.(type) {
		case xml.Directive:
			if containsFoldASCII(t, "DOCTYPE") || containsFoldASCII(t, "ENTITY") {
				return nil, ErrXMLBombRejected
			}
		case xml.StartElement:
			name := t.Name.Local
			if len(stack) == 0 {
				rootLocal = name
				switch rootLocal {
				case "Waybill", "XFWB":
					msgType = "XFWB"
					version = "3"
				case "HouseManifest", "XFHL":
					msgType = "XFHL"
					version = "3"
				case "HouseWaybill", "XFZB":
					msgType = "XFZB"
					version = "3"
				case "StatusMessage", "XFSU":
					msgType = "XFSU"
					version = "3"
				default:
					return nil, fmt.Errorf("unsupported Cargo-XML root element %q", rootLocal)
				}
			}
			stack = append(stack, name)
			if len(stack) > maxCargoXMLDepth {
				return nil, fmt.Errorf("%w (%d)", ErrXMLDepthExceeded, maxCargoXMLDepth)
			}
			if name == "IncludedCustomsNote" {
				hasOCI = true
			}
			if name == "StatusEvent" || name == "ReportedStatus" {
				curEventOpen = true
			}
		case xml.CharData:
			val := strings.TrimSpace(string(t))
			if val == "" || len(stack) == 0 {
				continue
			}
			switch {
			case pathEnds("BusinessHeaderDocument", "ID"):
				awbCandidates = append(awbCandidates, val)
			case pathEnds("MasterConsignment", "TransportContractDocument", "ID"):
				awbCandidates = append(awbCandidates, val)
			case pathEnds("StatusConsignment", "IncludedMasterConsignment", "TransportContractDocument", "ID"):
				awbCandidates = append(awbCandidates, val)
			case pathEnds("Consignment", "TransportContractDocument", "ID"):
				awbCandidates = append(awbCandidates, val)
			case pathEnds("OriginLocation", "ID"), pathEnds("FinalDestinationLocation", "ID"), pathEnds("OccurrenceLocation", "ID"), pathEnds("Location", "ID"):
				stations = append(stations, val)
			case pathEnds("HandlingSPHInstructions", "DescriptionCode"):
				shcCodes = append(shcCodes, strings.ToUpper(val))
			case pathEnds("ConsignorParty", "Name"):
				hasShipperName = true
			case pathEnds("ConsigneeParty", "Name"):
				hasConsigneeName = true
			case pathEnds("HarmonizedTariffCode"):
				if hasHS6Digits(val) {
					hasHS6 = true
				}
			case curEventOpen && (pathEnds("StatusCode") || pathEnds("ReasonCode")):
				statusCodes = append(statusCodes, strings.ToUpper(val))
			case curEventOpen && pathEnds("DiscrepancyCode"):
				discCodes = append(discCodes, strings.ToUpper(val))
			}
		case xml.EndElement:
			if t.Name.Local == "StatusEvent" || t.Name.Local == "ReportedStatus" {
				curEventOpen = false
			}
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}

	if rootLocal == "" {
		return nil, errors.New("invalid Cargo-XML: no root element found")
	}

	rep := &CheckReport{
		OK:          true,
		MessageType: msgType,
		Version:     version,
		LineCount:   len(lines),
		MaxLineLen:  maxLineLen,
		Diagnostics: []Diagnostic{},
	}

	addDiag := func(sev, code, msg, hint string) {
		rep.Diagnostics = append(rep.Diagnostics, Diagnostic{
			Severity: sev,
			Code:     code,
			Message:  msg,
			Hint:     hint,
		})
		if sev == "error" {
			rep.OK = false
		}
	}

	if len(awbCandidates) == 0 {
		if msgType != "XFZB" {
			addDiag("error", "ERR_MISSING_AWB", "missing Master Air Waybill ID in Cargo-XML document", "Include BusinessHeaderDocument/ID or TransportContractDocument/ID")
		}
	} else {
		awb, err := ValidateAWB(awbCandidates[0])
		if err != nil {
			addDiag("error", "ERR_AWB_INVALID", fmt.Sprintf("invalid AWB %q: %v", awbCandidates[0], err), "Expected 11-digit IATA AWB format PPP-SSSSSSSS")
		} else {
			rep.AWB = &awb
			if !awb.Valid {
				exp, _ := ComputeAWBCheckDigit(awb.Serial)
				addDiag("error", "ERR_AWB_CHECK_DIGIT",
					fmt.Sprintf("AWB %s failed Modulo-7 check digit (got %s, expected %s)", awb.Formatted, awb.CheckDigit, string(exp)),
					"Correct the final check digit using serial mod 7")
			}
		}
	}

	seenSt := make(map[string]bool)
	for _, st := range stations {
		u := strings.ToUpper(strings.TrimSpace(st))
		if seenSt[u] {
			continue
		}
		seenSt[u] = true
		if !isValidIATAStation(u) {
			addDiag("warning", "WARN_STATION_CODE", fmt.Sprintf("station code %q is not a 3-letter IATA code", st), "Use 3-letter uppercase airport codes (e.g. DXB, JFK)")
		}
	}

	seenSHC := make(map[string]bool)
	for _, code := range shcCodes {
		if seenSHC[code] {
			continue
		}
		seenSHC[code] = true
		if _, ok := SpecialHandlingCodes[code]; !ok {
			addDiag("warning", "WARN_UNKNOWN_SHC", fmt.Sprintf("unknown Special Handling Code %q", code), "Verify against IATA CIMP SHC table")
		}
	}

	if msgType == "XFSU" {
		if len(statusCodes) == 0 {
			addDiag("error", "ERR_MISSING_FSU_STATUS", "XFSU StatusMessage contains no StatusEvent or ReportedStatus codes", "Add StatusEvent/StatusCode or ReportedStatus/ReasonCode")
		} else {
			seen := make(map[string]bool)
			for _, sc := range statusCodes {
				if seen[sc] {
					continue
				}
				seen[sc] = true
				if _, ok := FSUStatuses[sc]; !ok {
					addDiag("warning", "WARN_UNKNOWN_FSU_STATUS", fmt.Sprintf("unknown FSU status code %q", sc), "Expected IATA milestone code such as RCS, DEP, ARR, RCF, NFD, DLV, DIS")
				}
			}
		}
		for _, dc := range discCodes {
			if _, ok := FSUDiscrepancies[dc]; !ok {
				addDiag("warning", "WARN_UNKNOWN_FSU_DISC", fmt.Sprintf("unknown FSU discrepancy code %q", dc), "Verify discrepancy code against IATA FSU table (e.g. MSCA, FDCA)")
			}
		}
	}

	if msgType == "XFWB" || msgType == "XFHL" || msgType == "XFZB" {
		ics2OK := rep.AWB != nil && rep.AWB.Valid && hasShipperName && hasConsigneeName && hasHS6 && hasOCI
		rep.ICS2Ready = ics2OK
		if !hasShipperName {
			addDiag("warning", "WARN_ICS2_MISSING_SHIPPER", "missing ConsignorParty/Name for EU ICS2 screening", "Populate ConsignorParty/Name")
		}
		if !hasConsigneeName {
			addDiag("warning", "WARN_ICS2_MISSING_CONSIGNEE", "missing ConsigneeParty/Name for EU ICS2 screening", "Populate ConsigneeParty/Name")
		}
		if !hasHS6 {
			addDiag("info", "INFO_ICS2_MISSING_HS6", "no 6+ digit HarmonizedTariffCode found for EU ICS2", "Add HarmonizedTariffCode for pre-loading security filing")
		}
		if !hasOCI {
			addDiag("info", "INFO_ICS2_MISSING_OCI", "no IncludedCustomsNote (OCI) element found for EU ICS2", "Add IncludedCustomsNote with customs/security identifiers")
		}
	}

	return rep, nil
}
