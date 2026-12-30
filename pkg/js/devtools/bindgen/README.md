## bindgen (aka bindings generator)

bindgen is a tool that automatically generated bindings for native go packages with 'goja'

Native Go packages are available [here](../../libs/)

Generated Output is available [here](../../generated/)

bindgen writes one type of output

- `go` => this directory contains corresponding goja bindings (actual bindings code) ex: [kerberos.go](../../generated/go/libkerberos/kerberos.go)

The TypeScript reference in [generated/ts](../../generated/ts/) is written by [tsgen](../tsgen/README.md).

