package redact_test

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/dnoe/r88lint/pkg/redact"
)

func ExampleRedactBAI2() {
	bai := strings.Join([]string{
		"01,JPMCUS33,ACME,261208,0800,1,,,2/",
		"02,ACME,JPMCUS33,1,261207,2359,USD,2/",
		"03,4455667788,USD,010,10000,,Z/",
		"16,165,5000,Z,REF1,CUST1,SECRET PAYEE/",
		"49,15000,3/",
		"98,15000,1,5/",
		"99,15000,1,7/",
	}, "\n")
	var out bytes.Buffer
	err := redact.RedactBAI2(strings.NewReader(bai), &out, redact.Options{Seed: "demo"})
	hasSecret := strings.Contains(out.String(), "SECRET PAYEE") || strings.Contains(out.String(), "4455667788")
	fmt.Println(err, hasSecret, strings.Contains(out.String(), "49,15000,3/"))
	// Output:
	// <nil> false true
}

func ExampleRedactMT940() {
	mt := strings.Join([]string{
		":20:STMT1",
		":25:DE89370400440532013000",
		":60F:C261208EUR100,00",
		":61:2612081208C10,00NTRFPRIVATE",
		":86:COUNTERPARTY NAME",
		":62F:C261208EUR110,00",
	}, "\n")
	var out bytes.Buffer
	err := redact.RedactMT940(strings.NewReader(mt), &out, redact.Options{Seed: "demo"})
	hasSecret := strings.Contains(out.String(), "DE89370400440532013000") || strings.Contains(out.String(), "COUNTERPARTY")
	fmt.Println(err, hasSecret, strings.Contains(out.String(), ":62F:C261208EUR110,00"))
	// Output:
	// <nil> false true
}
