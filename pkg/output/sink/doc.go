// Package sink is the one place nuclei opens a file for scan output.
//
// A scan artifact is a file someone else reads later: the -o report, the trace
// and error logs, a response store, a plan, a replay corpus, an exporter's
// document. The sink owns what every writer would otherwise decide for itself.
//
// # Permissions
//
// A file the sink creates is 0600, and a directory it creates for one is 0700,
// because results carry credentials, extracted response data and replayable
// requests. A file that already exists keeps the mode its owner gave it: a scan
// that appends to a 0644 report does not tighten it, and does not widen one it
// was given as 0600.
//
// # Modes
//
// A sink is opened in one of three modes, named for the flag that uses it:
//
//   - Replace writes the document to a temp file next to the destination and
//     renames it into place on Commit, so a reader sees the previous document
//     or the new one and never half of either. The whole-document reports
//     (json, sarif, pdf and each markdown report) use it; the csv report and
//     the markdown index stream instead, because a row is readable as soon as
//     it is written.
//   - Stream truncates the file on Open and writes each record as it comes, so
//     a report being followed while the scan runs is readable before it ends.
//     -o uses it.
//   - Append keeps what the file holds and repairs its last record. A record
//     the previous run was killed in the middle of has no newline, cannot be
//     read, and would be fused with the next one, so it is dropped on Open and
//     the byte count is reported. -resume uses it.
//
// # Records and errors
//
// WriteLine writes one record in one write call, so two workers cannot
// interleave halves of two records and a killed run leaves whole lines. The
// first error a sink hits is latched, and every later write and Commit return
// it, so a lost report is reported once at exit instead of logged per record.
//
// # Closing
//
// A Registry owns the artifacts of one scan. Track names each one as it is
// opened, and CloseAll closes them once and returns their errors, one per
// artifact, naming the path and the failure. The exit path calls it after the
// scan has stopped writing results and turns its error into a non-zero exit
// status, so a scan whose report is incomplete never exits 0.
package sink
