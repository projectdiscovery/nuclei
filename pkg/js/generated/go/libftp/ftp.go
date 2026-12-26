package ftp

import (
	lib_ftp "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/ftp"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/gojs"
)

var (
	module = gojs.NewGojaModule("nuclei/ftp")
)

func init() {
	module.Set(
		gojs.Objects{
			// Functions
			"CheckLogin":         lib_ftp.CheckLogin,
			"GrabBanner":         lib_ftp.GrabBanner,
			"IsAnonymousAllowed": lib_ftp.IsAnonymousAllowed,
			"IsFTP":              lib_ftp.IsFTP,

			// Var and consts

			// Objects / Classes
			"Client":         gojs.GetClassConstructor[lib_ftp.Client](&lib_ftp.Client{}),
			"ConnectOptions": gojs.GetClassConstructor[lib_ftp.ConnectOptions](&lib_ftp.ConnectOptions{}),
			"ConnectResult":  gojs.GetClassConstructor[lib_ftp.ConnectResult](&lib_ftp.ConnectResult{}),
		},
	).Register()
}

func Enable(runtime *goja.Runtime) {
	module.Enable(runtime)
}
