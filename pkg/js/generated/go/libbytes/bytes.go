package bytes

import (
	lib_bytes "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/bytes"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/gojs"
)

var (
	module = gojs.NewGojaModule("nuclei/bytes")
)

func init() {
	module.Set(
		gojs.Objects{
			// Functions
			"Concat":      lib_bytes.Concat,
			"Equal":       lib_bytes.Equal,
			"FromBase64":  lib_bytes.FromBase64,
			"FromBigInt":  lib_bytes.FromBigInt,
			"FromHex":     lib_bytes.FromHex,
			"FromString":  lib_bytes.FromString,
			"Hexdump":     lib_bytes.Hexdump,
			"IndexOf":     lib_bytes.IndexOf,
			"NewBuffer":   lib_bytes.NewBuffer,
			"NewReader":   lib_bytes.NewReader,
			"ToBase64":    lib_bytes.ToBase64,
			"ToBase64URL": lib_bytes.ToBase64URL,
			"ToBigInt":    lib_bytes.ToBigInt,
			"ToHex":       lib_bytes.ToHex,
			"ToString":    lib_bytes.ToString,
			"Xor":         lib_bytes.Xor,

			// Var and consts

			// Objects / Classes
			"Buffer": lib_bytes.NewBuffer,
			"Reader": lib_bytes.NewReader,
		},
	).Register()
}

func Enable(runtime *goja.Runtime) {
	module.Enable(runtime)
}
