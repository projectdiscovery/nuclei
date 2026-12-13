# nuclei: expression engine work (in progress)

Area: template text rendering - expression scanning/compilation (pkg/protocols/common/expressions, replacer, render).

## Confirmed defects (measured)
1. Quadratic scan: findExpressionSpans tries every later close marker as a candidate expression for each `{{`, calling govaluate parse each time. Failed parses are never cached.
   Benchmark (280-byte HTTP request template, 6 placeholders + 4 expressions, base 30 keys):
     Evaluate realistic   71080 ns/op  34883 B  348 allocs
     findExpressionSpans  64269 ns/op  (90% of the total); 64% of CPU in govaluate.parseTokens
     placeholder-only     21861 ns/op
2. maxIterations = 250 in findExpressionSpans silently stops the scan: 260 expressions -> 9 left unevaluated (verified).

## Planned change (one coherent PR)
- fast path: a bare placeholder name between `{{ }}` is not an expression; advance past it (no candidate retries).
- negative parse cache for sources with no `(` (cannot depend on runtime helper registration).
- remove the 250 cap (loop always advances, termination is guaranteed).
- rewrite isExpression: one cached parse + Vars()/function-token test instead of substring matching over base keys (kills per-call getFunctionsNames allocation).
- compiled render plan (segments: literal / placeholder / expression) cached per source text; single-pass render, no scan/parse per call.
- tests: unit per fix, differential old-vs-new over tricky inputs, cap regression, benchmarks.

## Build notes (2GB box, 1 CPU)
go build/test with: GOFLAGS=-p=1 GOMAXPROCS=1 GOGC=30 GOMEMLIMIT=1200MiB
and -gcflags='github.com/anthropics/anthropic-sdk-go/...=-N -l' (that package OOMs the compiler otherwise).
Push: token at /home/sandbox/.vault/github-pat-instinct-push-classic-20261205-baf2c0/password (public_repo scope, hakarrr).
Fork: hakarrr/nuclei (default dev).

## State (run 1, commit 772dd5c on perf/expression-plan)
Done + tested: placeholder fast path, failure cache (sources without '('), marker cap removed, isExpression rewritten.
Differential test vs the old scan over 19 tricky inputs: identical.
Numbers (same bench, before -> after, benchtime 2000x):
  BenchmarkEvaluatePlaceholderHeavy  20153 ns / 136 allocs -> 456 ns / 1 alloc
  BenchmarkEvaluateExpressionHeavy    1821 ns / 16 allocs  -> 1782 ns / 16 allocs (unchanged)
Package tests green: expressions, render, variables, replacer, operators, dsl, matchers, extractors.

## Remaining cost split (placeholder-heavy, 456 ns total)
  replacer.Replace      292 ns (1 alloc)   <- second pass over the same text
  findExpressionSpans   153 ns (0 allocs)
=> a single-pass renderer that writes literals and resolved markers into one builder removes the second pass.

## Next: compiled render plan (the rest of the PR)
Design that keeps today's semantics exactly:
  plan = list of markers, each with its ordered candidate spans (end, source, compiled|nil, hasHelper, vars, bare)
  render: for each marker, pick the first candidate where isExpression(base); else if first candidate is a bare
          name present in base -> placeholder value; else emit the marker text unchanged.
  candidates per marker capped at 4; past that the marker is marked rescan and falls back to findExpressionSpans.
  plan cache: bounded like compiledCache, keyed by the text, maxCachedSourceLen limit.
  dynamic expressions (text containing {{ or section markers, inlined per request) stay on the uncached path.
Tests to add: differential plan-render vs evaluate over the 305 YAML test templates + adversarial inputs, cap
regression, concurrency (parallel render sharing one plan), benchmarks.
Then: full suite in batches, issue, PR.
