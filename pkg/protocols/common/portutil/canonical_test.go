package portutil

import "testing"

func TestResolvePortCanonicalNumericForm(t *testing.T) {
	for input, want := range map[string]string{"+80": "80", "00080": "80", "065535": "65535", "443": "443"} {
		got, err := ResolvePort(input)
		if err != nil || got != want {
			t.Errorf("ResolvePort(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{"0", "65536", "-80"} {
		if _, err := ResolvePort(input); err == nil {
			t.Errorf("accepted invalid port %q", input)
		}
	}
}
