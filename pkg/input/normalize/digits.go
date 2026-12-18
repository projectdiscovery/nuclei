package normalize

// isAllDigits reports whether s is a non-empty run of ASCII digits [0-9].
// It matches Go's regexp \d (ASCII-only, not unicode.IsDigit).
func isAllDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
