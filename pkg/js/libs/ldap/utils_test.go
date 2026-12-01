package ldap

import "testing"

func TestDecodeSID(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "empty",
			in:   "",
			want: "",
		},
		{
			name: "shorter than header",
			in:   "\x01\x05",
			want: "",
		},
		{
			name: "seven bytes",
			in:   "\x01\x00\x00\x00\x00\x00\x00",
			want: "",
		},
		{
			name: "missing subauthority bytes",
			in:   "\x01\x01\x00\x00\x00\x00\x00\x05",
			want: "",
		},
		{
			name: "truncated subauthority",
			in:   "\x01\x02\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00\x01\x00",
			want: "",
		},
		{
			name: "ascii string",
			in:   "S-1-5-21-3623811015-3361044348-30300820-1013",
			want: "",
		},
		{
			name: "null authority zero subauthorities",
			in:   "\x01\x00\x00\x00\x00\x00\x00\x00",
			want: "S-1-0",
		},
		{
			name: "valid domain sid",
			in:   "\x01\x05\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00\xc7\xfe\xff\xd7\x7c\xec\x50\xc8\x14\x5c\xce\x01\xf5\x03\x00\x00",
			want: "S-1-5-21-3623878343-3360746620-30301204-1013",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := DecodeSID(tc.in); got != tc.want {
				t.Fatalf("DecodeSID(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
