//go:build !race

package output

// raceDetectorEnabled reports whether the race detector instruments this test
// binary. Allocation counts are only comparable between builds of the same
// kind, so a test that asserts one has to know which kind it is running in.
const raceDetectorEnabled = false
