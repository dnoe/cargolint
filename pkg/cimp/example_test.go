package cimp_test

import (
	"fmt"

	"github.com/dnoe/cargolint/pkg/cimp"
)

func ExampleValidateAWB() {
	awb, err := cimp.ValidateAWB("176-12345675")
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s valid=%v airline=%s\n", awb.Formatted, awb.Valid, awb.AirlineName)
	// Output:
	// 176-12345675 valid=true airline=Emirates SkyCargo
}

func ExampleCheck() {
	fwb := []byte("FWB/16\n176-12345675DXBLHR/T10K1250.50\nSHP\n/ACME EXPORTS\n/12 CARGO WAY\n/DUBAI/AE\nCNE\n/EU IMPORTS GMBH\n/44 LOGISTICS RD\n/FRANKFURT/DE\nRTD/1/P10/K1250.50/CQ/W1250.50/R2.00/T2501.00/NG/COTTON KNIT T-SHIRTS/NH/610910\nPPD/WT2501.00\nOCI/DE/SHP/T/DE1234567890123\n")
	rep, err := cimp.Check(fwb)
	if err != nil {
		panic(err)
	}
	fmt.Printf("ok=%v type=%s ics2=%v\n", rep.OK, rep.MessageType, rep.ICS2Ready)
	// Output:
	// ok=true type=FWB ics2=true
}

func ExampleExplain() {
	entries := cimp.Explain("FDCA")
	for _, e := range entries {
		fmt.Printf("%s: %s (%s)\n", e.Category, e.Code, e.Name)
	}
	// Output:
	// FSU Discrepancy: FDCA (Found Cargo)
}

func ExampleChargeableWeightHundredthsKg() {
	act, vol, chg := cimp.ChargeableWeightHundredthsKg(5000, [][3]int64{{100, 80, 60}}, []int64{1}, 6000)
	fmt.Printf("actual=%s vol=%s chargeable=%s\n",
		cimp.FormatDecimalInt64(act, 2),
		cimp.FormatDecimalInt64(vol, 2),
		cimp.FormatDecimalInt64(chg, 2))
	// Output:
	// actual=50.00 vol=80.00 chargeable=80.00
}
