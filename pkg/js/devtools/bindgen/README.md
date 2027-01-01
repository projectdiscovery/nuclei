## bindgen (aka bindings generator)

bindgen is a tool that automatically generated bindings for native go packages with 'goja'

Native Go packages are available [here](../../libs/)

Generated Output is available [here](../../generated/)

bindgen generates the Go bindings output:

- `go` => this directory contains corresponding goja bindings (actual bindings code) ex: [kerberos.go](../../generated/go/libkerberos/kerberos.go)

The older `js` and `markdown` outputs are no longer generated; their calls are commented out in [cmd/bindgen/main.go](./cmd/bindgen/main.go). The API reference is now generated as TypeScript into [generated/ts](../../generated/ts/) by [tsgen](../tsgen/README.md). Run `make jsupdate-all` from the repository root to regenerate both the bindings and the reference.

