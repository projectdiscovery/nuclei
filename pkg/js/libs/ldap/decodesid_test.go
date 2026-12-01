package ldap

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDecodeSID(t *testing.T) {
	valid := "\x01\x02\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00\xf5\x03\x00\x00"

	require.Equal(t, "S-1-5-21-1013", DecodeSID(valid))
	require.Equal(t, "S-1-5", DecodeSID("\x01\x00\x00\x00\x00\x00\x00\x05"))

	for name, in := range map[string]string{
		"empty":                    "",
		"one byte":                 "\x01",
		"short header":             "\x01\x05\x00\x00\x00\x00\x00",
		"truncated sub authority":  "\x01\x01\x00\x00\x00\x00\x00\x05",
		"partly truncated":         valid[:len(valid)-1],
		"text instead of a binary": "S-1-5-21-3623811015",
	} {
		t.Run(name, func(t *testing.T) {
			require.NotPanics(t, func() { require.Empty(t, DecodeSID(in)) })
		})
	}
}
