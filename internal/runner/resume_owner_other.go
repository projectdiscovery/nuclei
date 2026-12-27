//go:build !unix

package runner

import "io/fs"

// preserveResumeOwner is a no-op where file ownership is not a Unix uid and gid.
func preserveResumeOwner(string, fs.FileInfo) {}
