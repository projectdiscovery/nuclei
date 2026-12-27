package net

import (
	lib_net "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/net"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/gojs"
)

var (
	module = gojs.NewGojaModule("nuclei/net")
)

func init() {
	module.Set(
		gojs.Objects{
			// Functions
			"Listen":             lib_net.Listen,
			"ListenUDP":          lib_net.ListenUDP,
			"Open":               lib_net.Open,
			"OpenTLS":            lib_net.OpenTLS,
			"OpenTLSWithOptions": lib_net.OpenTLSWithOptions,
			"Race":               lib_net.Race,

			// Var and consts
			"MaxRaceConnections": lib_net.MaxRaceConnections,

			// Objects / Classes
			"Listener":   gojs.GetClassConstructor[lib_net.Listener](&lib_net.Listener{}),
			"NetConn":    gojs.GetClassConstructor[lib_net.NetConn](&lib_net.NetConn{}),
			"TLSOptions": gojs.GetClassConstructor[lib_net.TLSOptions](&lib_net.TLSOptions{}),
			"UDPConn":    gojs.GetClassConstructor[lib_net.UDPConn](&lib_net.UDPConn{}),
		},
	).Register()
}

func Enable(runtime *goja.Runtime) {
	module.Enable(runtime)
}
