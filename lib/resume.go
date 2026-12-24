package nuclei

import (
	"encoding/json"
	"os"

	"github.com/pkg/errors" //nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
	"github.com/projectdiscovery/nuclei/v3/pkg/output/sink"
	"github.com/projectdiscovery/nuclei/v3/pkg/types" //nolint:depguard // No depguard rules are configured, so its default list allows only the standard library.
)

// loadResumeCfg returns the scan progression stored in the file set by
// WithResumeFile, or an empty one when the file does not exist yet. It mirrors
// what the CLI runner does for -resume. The thread-safe engine ignores the file,
// so a malformed one must not stop it from starting.
func (e *NucleiEngine) loadResumeCfg() (*types.ResumeCfg, error) {
	resumeCfg := types.NewResumeCfg()
	if e.mode == threadSafe || !e.opts.ShouldLoadResume() {
		return resumeCfg, nil
	}

	data, err := os.ReadFile(e.opts.Resume)
	if err != nil {
		return nil, errors.Wrap(err, "could not read resume file")
	}

	err = json.Unmarshal(data, resumeCfg)
	if err != nil {
		return nil, errors.Wrapf(err, "could not parse resume file %q", e.opts.Resume)
	}

	resumeCfg.Compile()

	return resumeCfg, nil
}

// resetResumeProgress drops the progress that earlier calls on this engine
// recorded. Each call then starts like a new CLI run with -resume: it skips what
// the loaded file marks as done and saves what it did itself over the loaded
// progress. Without it, a template that an earlier call finished stays completed
// in the next call's saved file, and resuming from that file skips work the call
// never finished.
func (e *NucleiEngine) resetResumeProgress() {
	resumeCfg := e.executerOpts.ResumeCfg

	resumeCfg.Lock()
	defer resumeCfg.Unlock()

	resumeCfg.Current = make(map[string]*types.ResumeInfo)
}

// saveResumeCfg writes the scan progression to the file set by WithResumeFile.
// It mirrors Runner.SaveResumeConfig, which the CLI calls on interrupt.
func (e *NucleiEngine) saveResumeCfg() error {
	path := e.opts.Resume

	data, err := json.MarshalIndent(e.executerOpts.ResumeCfg.Snapshot(), "", "\t")
	if err != nil {
		return errors.Wrap(err, "could not encode resume configuration")
	}

	// Replace mode writes a temp file next to the destination and renames it on
	// commit, so a scan killed during the write leaves the previous checkpoint
	// in place instead of a truncated one. The sink creates the directory 0700
	// and the file 0600, as this did before.
	file, err := sink.Open(sink.Options{Path: path, Mode: sink.Replace})
	if err != nil {
		return errors.Wrapf(err, "could not write resume file %q", path)
	}
	if err := file.Write(data); err != nil {
		// Close discards the temp file and keeps the destination as it was.
		_ = file.Close()

		return errors.Wrapf(err, "could not write resume file %q", path)
	}
	// Commit publishes the file, so its error is the one that says the
	// checkpoint was lost and has to reach the caller.
	if err := file.Commit(); err != nil {
		return errors.Wrapf(err, "could not write resume file %q", path)
	}

	return nil
}
