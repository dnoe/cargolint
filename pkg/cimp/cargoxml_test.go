package cimp

import (
	"errors"
	"strings"
	"testing"
)

const sampleXFWBValid = `<?xml version="1.0" encoding="UTF-8"?>
<Waybill xmlns="iata:waybill:1">
  <BusinessHeaderDocument><ID>176-12345675</ID></BusinessHeaderDocument>
  <MasterConsignment>
    <OriginLocation><ID>DXB</ID></OriginLocation>
    <FinalDestinationLocation><ID>JFK</ID></FinalDestinationLocation>
    <ConsignorParty><Name>AL FUTTAIM LOGISTICS LLC</Name></ConsignorParty>
    <ConsigneeParty><Name>METRO AIR FREIGHT INC</Name></ConsigneeParty>
    <HandlingSPHInstructions><DescriptionCode>GEN</DescriptionCode></HandlingSPHInstructions>
    <IncludedCustomsNote><CountryID>DE</CountryID><SubjectCode>SHP</SubjectCode><ContentCode>T</ContentCode><Content>DE1234567890</Content></IncludedCustomsNote>
    <ApplicableFreightRateServiceCharge>
      <LineNumber>1</LineNumber>
      <HarmonizedTariffCode>847130</HarmonizedTariffCode>
    </ApplicableFreightRateServiceCharge>
  </MasterConsignment>
</Waybill>`

const sampleXFSUStatusConsignment = `<?xml version="1.0" encoding="UTF-8"?>
<rsm:StatusMessage xmlns:rsm="iata:statusmessage:1">
  <rsm:StatusConsignment>
    <rsm:IncludedMasterConsignment>
      <rsm:TransportContractDocument><rsm:ID>020-87654324</rsm:ID></rsm:TransportContractDocument>
      <rsm:OriginLocation><rsm:ID>FRA</rsm:ID></rsm:OriginLocation>
      <rsm:FinalDestinationLocation><rsm:ID>ORD</rsm:ID></rsm:FinalDestinationLocation>
    </rsm:IncludedMasterConsignment>
    <rsm:ReportedStatus>
      <rsm:ReasonCode>RCS</rsm:ReasonCode>
      <rsm:Location><rsm:ID>FRA</rsm:ID></rsm:Location>
    </rsm:ReportedStatus>
    <rsm:ReportedStatus>
      <rsm:ReasonCode>DEP</rsm:ReasonCode>
      <rsm:Location><rsm:ID>FRA</rsm:ID></rsm:Location>
    </rsm:ReportedStatus>
  </rsm:StatusConsignment>
</rsm:StatusMessage>`

func TestIsCargoXML(t *testing.T) {
	if !IsCargoXML([]byte("  \n<Waybill/>")) {
		t.Fatal("expected whitespace-prefixed XML to match")
	}
	bom := append([]byte{0xEF, 0xBB, 0xBF}, []byte("<?xml version=\"1.0\"?><XFSU/>")...)
	if !IsCargoXML(bom) {
		t.Fatal("expected BOM-prefixed XML to match")
	}
	if IsCargoXML([]byte("FWB/16\n176-12345675DXBJFK/T10K100")) {
		t.Fatal("expected Cargo-IMP not to match IsCargoXML")
	}
}

func TestCheckCargoXMLVariants(t *testing.T) {
	rep, err := CheckCargoXML([]byte(sampleXFWBValid))
	if err != nil {
		t.Fatalf("CheckCargoXML(XFWB) error: %v", err)
	}
	if !rep.OK || rep.MessageType != "XFWB" || !rep.ICS2Ready {
		t.Fatalf("unexpected XFWB report: %+v", rep)
	}
	if rep.AWB == nil || rep.AWB.Formatted != "176-12345675" || !rep.AWB.Valid {
		t.Fatalf("unexpected AWB: %+v", rep.AWB)
	}

	rep, err = CheckCargoXML([]byte(sampleXFSUStatusConsignment))
	if err != nil {
		t.Fatalf("CheckCargoXML(XFSU StatusConsignment) error: %v", err)
	}
	if !rep.OK || rep.MessageType != "XFSU" {
		t.Fatalf("unexpected XFSU report: %+v", rep)
	}
	if rep.AWB == nil || rep.AWB.Formatted != "020-87654324" {
		t.Fatalf("unexpected XFSU AWB: %+v", rep.AWB)
	}

	xfhl := `<HouseManifest><BusinessHeaderDocument><ID>176-12345675</ID></BusinessHeaderDocument></HouseManifest>`
	if r, err := CheckCargoXML([]byte(xfhl)); err != nil || r.MessageType != "XFHL" || !r.OK {
		t.Fatalf("unexpected XFHL result: r=%+v err=%v", r, err)
	}

	xfzb := `<HouseWaybill><MasterConsignment><TransportContractDocument><ID>176-12345675</ID></TransportContractDocument></MasterConsignment><ID>HAWB1</ID></HouseWaybill>`
	if r, err := CheckCargoXML([]byte(xfzb)); err != nil || r.MessageType != "XFZB" || !r.OK {
		t.Fatalf("unexpected XFZB result: r=%+v err=%v", r, err)
	}
}

func TestCheckCargoXMLDiagnosticsAndSecurity(t *testing.T) {
	badAWB := `<Waybill><BusinessHeaderDocument><ID>176-12345670</ID></BusinessHeaderDocument><MasterConsignment><OriginLocation><ID>DX1</ID></OriginLocation><HandlingSPHInstructions><DescriptionCode>ZZZ</DescriptionCode></HandlingSPHInstructions></MasterConsignment></Waybill>`
	rep, err := CheckCargoXML([]byte(badAWB))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rep.OK {
		t.Fatalf("expected invalid check digit to fail OK: %+v", rep)
	}
	var sawAWB, sawStation, sawSHC bool
	for _, d := range rep.Diagnostics {
		if d.Code == "ERR_AWB_CHECK_DIGIT" {
			sawAWB = true
		}
		if d.Code == "WARN_STATION_CODE" {
			sawStation = true
		}
		if d.Code == "WARN_UNKNOWN_SHC" {
			sawSHC = true
		}
	}
	if !sawAWB || !sawStation || !sawSHC {
		t.Fatalf("missing expected diagnostics: %+v", rep.Diagnostics)
	}

	emptyXFSU := `<StatusMessage><BusinessHeaderDocument><ID>176-12345675</ID></BusinessHeaderDocument></StatusMessage>`
	if rep, err := CheckCargoXML([]byte(emptyXFSU)); err != nil || rep.OK {
		t.Fatalf("expected empty XFSU to fail: rep=%+v err=%v", rep, err)
	}

	unknownFSU := `<StatusMessage><BusinessHeaderDocument><ID>176-12345675</ID></BusinessHeaderDocument><StatusEvent><StatusCode>QQQ</StatusCode><DiscrepancyCode>BAD</DiscrepancyCode></StatusEvent></StatusMessage>`
	if rep, err := CheckCargoXML([]byte(unknownFSU)); err != nil || !rep.OK || len(rep.Diagnostics) < 2 {
		t.Fatalf("expected warnings for unknown FSU/DIS: rep=%+v err=%v", rep, err)
	}

	xxe := `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Waybill/>`
	if _, err := CheckCargoXML([]byte(xxe)); !errors.Is(err, ErrXMLBombRejected) {
		t.Fatalf("expected ErrXMLBombRejected, got %v", err)
	}

	deep := strings.Repeat("<a>", 40) + strings.Repeat("</a>", 40)
	if _, err := CheckCargoXML([]byte("<Waybill>" + deep + "</Waybill>")); !errors.Is(err, ErrXMLDepthExceeded) {
		t.Fatalf("expected ErrXMLDepthExceeded, got %v", err)
	}
}

func TestSplitCargoXMLBounded(t *testing.T) {
	stream := sampleXFWBValid + "\n" + sampleXFSUStatusConsignment
	docs, err := SplitCargoXMLBounded([]byte(stream), 10)
	if err != nil {
		t.Fatalf("SplitCargoXMLBounded error: %v", err)
	}
	if len(docs) != 2 {
		t.Fatalf("expected 2 docs, got %d", len(docs))
	}
	if _, err := SplitCargoXMLBounded([]byte(stream), 1); !errors.Is(err, ErrBatchLimitExceeded) {
		t.Fatalf("expected ErrBatchLimitExceeded, got %v", err)
	}
	xxeBatch := sampleXFWBValid + "\n<!DOCTYPE a><Waybill/>"
	if _, err := SplitCargoXMLBounded([]byte(xxeBatch), 10); !errors.Is(err, ErrXMLBombRejected) {
		t.Fatalf("expected ErrXMLBombRejected in batch, got %v", err)
	}

	// Dense XML batch with maxDocs=250 must still abort once total tokens exceed maxCargoXMLTokens*4 (262,144).
	const elems = 132000 // 2 tokens each (StartElement + EndElement) > 262,144 tokens
	dense := "<Waybill>" + strings.Repeat("<a/>", elems) + "</Waybill>"
	if _, err := SplitCargoXMLBounded([]byte(dense), 250); !errors.Is(err, ErrXMLComplexityExceeded) {
		t.Fatalf("expected ErrXMLComplexityExceeded for dense batch with maxDocs=250, got %v", err)
	}
}
