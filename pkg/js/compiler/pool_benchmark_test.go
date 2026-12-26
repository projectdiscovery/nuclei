package compiler

import (
	"context"
	"testing"
)

// BenchmarkExecuteProgramPooled measures the cost of one pooled execution of a
// small script, which is the per-template overhead a scan pays for every
// javascript request.
func BenchmarkExecuteProgramPooled(b *testing.B) {
	script := `Export("hello")`
	program, err := SourceAutoMode(script, false)
	if err != nil {
		b.Fatal(err)
	}
	args := NewExecuteArgs()
	args.Args["Host"] = "example.com"

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		opts := &ExecuteOptions{Source: &script}
		if _, err := ExecuteProgram(context.Background(), program, args, opts); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkExecuteProgramNonPooled measures a script without export tokens,
// which runs on a runtime built for that one execution.
func BenchmarkExecuteProgramNonPooled(b *testing.B) {
	script := `var x = 1; var y = x + 1;`
	program, err := SourceAutoMode(script, false)
	if err != nil {
		b.Fatal(err)
	}
	args := NewExecuteArgs()
	args.Args["Host"] = "example.com"

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		opts := &ExecuteOptions{Source: &script}
		if _, err := ExecuteProgram(context.Background(), program, args, opts); err != nil {
			b.Fatal(err)
		}
	}
}
