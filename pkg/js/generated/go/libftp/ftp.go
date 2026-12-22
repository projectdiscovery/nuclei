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
			"NewFTPClient": lib_ftp.NewFTPClient,

			// Var and consts

			// Objects / Classes
			"Client":           lib_ftp.NewFTPClient,
			"FTPLoginResponse": gojs.GetClassConstructor[lib_ftp.FTPLoginResponse](&lib_ftp.FTPLoginResponse{}),
			"FTPResponse":      gojs.GetClassConstructor[lib_ftp.FTPResponse](&lib_ftp.FTPResponse{}),
		},
	).Register()
}

func Enable(runtime *goja.Runtime) {
	module.Enable(runtime)
}
