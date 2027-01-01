## devtools

devtools contains tools and scripts to automate boring tasks related to javascript layer/ packages.

### bindgen

[bindgen](./bindgen/README.md) is a tool that automatically generated bindings for native go packages with 'goja'


### scrapefuncs

[scrapefuncs](./scrapefuncs/README.md) is a tool to scrapes all helper functions exposed in javascript with help of go/ast and generates a js file with jsdoc comments using LLM (OpenAI)


### tsgen

[tsgen](./tsgen/README.md) is a tool that generates the TypeScript API reference in [generated/ts](../generated/ts/) from the Go packages in [libs](../libs/)


### Regenerating bindings and API reference

Run these from the root of the repository, one after the other

```console
make jsupdate-bindgen
make jsupdate-tsgen
```

The first runs bindgen, which writes the Go bindings to [generated/go](../generated/go/). The second runs tsgen, which writes the TypeScript reference to [generated/ts](../generated/ts/). Both are generated from [libs](../libs/), so make corrections there and not in the generated files


### Notes

we currently use [clean-jsdoc-theme](https://www.npmjs.com/package/clean-jsdoc-theme) demo at [sample-jsproto-docs/](https://projectdiscovery.github.io/js-proto-docs/)