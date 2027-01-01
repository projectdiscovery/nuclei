package normalize

import (
	"regexp"
	"testing"
)

// referenceNumeric is the original regexp isAllDigits replaces.
var referenceNumeric = regexp.MustCompile(`^\d+$`)

func TestIsAllDigits(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"", false},
		{"0", true},
		{"1234567890", true},
		{"12a", false},
		{" 12", false},
		{"12\n", false},
		{"１２３", false}, // full-width digits: \d is ASCII-only
		{"١٢٣", false}, // Arabic-Indic digits
	}
	for _, tt := range tests {
		if got := isAllDigits(tt.in); got != tt.want {
			t.Errorf("isAllDigits(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func BenchmarkNumericSegment(b *testing.B) {
	cases := []struct {
		name string
		in   string
	}{
		{"short", "42"},
		{"typical-id", "123456789"},
		{"long", "1234567890123456789012345678901234567890"},
		{"reject-letter", "12345678a"},
		{"reject-multibyte", "１２３４５６７８"},
	}

	for _, c := range cases {
		b.Run("regexp/"+c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_ = referenceNumeric.MatchString(c.in)
			}
		})
		b.Run("manual/"+c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_ = isAllDigits(c.in)
			}
		})
	}
}
