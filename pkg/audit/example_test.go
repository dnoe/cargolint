package audit_test

import (
	"fmt"
	"strings"

	"github.com/dnoe/r88lint/pkg/audit"
)

func ExampleAuditBAI2() {
	bai := strings.Join([]string{
		"01,JPMCUS33,CORP01,261208,0800,1,,,2/",
		"02,CORP01,JPMCUS33,1,261207,2359,USD,2/",
		"03,1234567890,USD,010,10000,,Z,015,15000,,Z/",
		"16,165,5000,Z,REF1,CUST1,ACH CREDIT/",
		"49,30000,3/",
		"98,30000,1,5/",
		"99,30000,1,7/",
	}, "\n")
	rep, err := audit.AuditBAI2(strings.NewReader(bai))
	fmt.Println(err, rep.Valid, rep.Reconciled, rep.TransactionCount)
	// Output:
	// <nil> true true 1
}

func ExampleAuditMT940() {
	mt := strings.Join([]string{
		":20:REF001",
		":25:DE89370400440532013000",
		":60F:C261208EUR100,00",
		":61:2612081208C25,00NTRFREF1",
		":62F:C261208EUR125,00",
	}, "\n")
	rep, err := audit.AuditMT940(strings.NewReader(mt))
	fmt.Println(err, rep.Valid, rep.Reconciled, rep.TransactionCount)
	// Output:
	// <nil> true true 1
}
