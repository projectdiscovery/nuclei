package xmldecl

import "testing"

func TestHas(t *testing.T) {
	tests := map[string]bool{
		`<?xml version="1.0"?><a/>`:         true,
		"\ufeff<?xml version=\"1.0\"?><a/>": true,
		"\n  <?xml version=\"1.0\"?><a/>":   true,
		"\ufeff\r\n<?xml?>":                 true,
		`<a/>`:                              false,
		`<html><?xml?></html>`:              false,
		``:                                  false,
	}
	for in, want := range tests {
		if got := Has(in); got != want {
			t.Errorf("Has(%q) = %v, want %v", in, got, want)
		}
	}
}
