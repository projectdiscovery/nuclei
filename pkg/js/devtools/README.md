## devtools

devtools contains tools and scripts to automate boring tasks related to javascript layer/ packages.

### bindgen

[bindgen](./bindgen/README.md) is a tool that automatically generated bindings for native go packages with 'goja'


### scrapefuncs

[scrapefuncs](./scrapefuncs/README.md) is a tool to scrapes all helper functions exposed in javascript with help of go/ast and generates a js file with jsdoc comments using LLM (OpenAI)


### tsgen

[tsgen](./tsgen/README.md) is a tool that generates the TypeScript reference for the JavaScript libraries into `pkg/js/generated/ts` from the Go doc comments in `pkg/js/libs`.

### Generating bindings and the TypeScript reference

Run the following from the repository root:

```console
make jsupdate-all
```

This runs bindgen to regenerate the Go bindings in `pkg/js/generated/go` and tsgen to regenerate the TypeScript reference in `pkg/js/generated/ts`.