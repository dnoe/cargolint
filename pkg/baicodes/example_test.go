package baicodes_test

import (
	"fmt"

	"github.com/dnoe/r88lint/pkg/baicodes"
)

func ExampleLookup() {
	info, ok := baicodes.Lookup("165")
	fmt.Println(ok, info.Level, info.Polarity, info.Description)
	// Output:
	// true Detail Credit Preauthorized ACH Credit
}

func ExampleParseDecimalMinorUnits() {
	minor, err := baicodes.ParseDecimalMinorUnits("-14250,75", 2)
	fmt.Println(minor, err)
	// Output:
	// -1425075 <nil>
}

func ExampleFormatMinorUnits() {
	fmt.Println(baicodes.FormatMinorUnits(-1425075, 2))
	// Output:
	// -14250.75
}
