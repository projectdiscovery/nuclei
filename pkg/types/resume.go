package types

import (
	"fmt"
	"math"
	"path/filepath"
	"sync"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/rs/xid"
)

// DefaultResumeFileName is the default filename for the resume file.
const (
	DefaultResumeFileName      = "resume-%s.cfg"
	defaultCrashResumeFileName = "crash-resume-file-%s.dump"
)

func DefaultResumeFilePath() string {
	stateDir := config.DefaultConfig.GetStateDir()
	resumeFile := filepath.Join(stateDir, fmt.Sprintf(DefaultResumeFileName, xid.New().String()))

	return resumeFile
}

// DefaultCrashResumeFilePath returns the generated crash checkpoint path.
func DefaultCrashResumeFilePath(id string) string {
	return filepath.Join(config.DefaultConfig.GetStateDir(), fmt.Sprintf(defaultCrashResumeFileName, id))
}

// ResumeCfg contains the scan progression
type ResumeCfg struct {
	sync.RWMutex
	ResumeFrom map[string]*ResumeInfo `json:"resumeFrom"`
	Current    map[string]*ResumeInfo `json:"-"`
	// InputsDigest identifies the ordered input list the saved positions are
	// indexes into. A position means "the nth input", so the same positions
	// describe another set of targets once the list changes: the digest is what
	// lets a resumed scan tell that the checkpoint is not about its own list.
	// A checkpoint written before the field existed carries none, and cannot be
	// checked.
	InputsDigest string `json:"inputsDigest,omitempty"`
}

type ResumeInfo struct {
	sync.RWMutex
	Completed bool                `json:"completed"`
	InFlight  map[uint32]struct{} `json:"inFlight"`
	SkipUnder uint32              `json:"-"`
	Repeat    map[uint32]struct{} `json:"-"`
	DoAbove   uint32              `json:"-"`
	// InputsDone is set when the scan went through every input of this entry
	// but a result was lost on the targets left in flight. Every other target is
	// done then, so a resume runs only the ones in flight.
	InputsDone bool `json:"inputsDone,omitempty"`

	// reopened is set once a target of this entry had to be run again because
	// the result it produced never reached a sink. The completion the entry
	// earns afterwards must not hide that target: a completed entry makes every
	// resume skip it.
	reopened bool
	// reopenedTargets are the indexes ReopenTarget put back in flight. A worker
	// that returns normally afterwards must not take them out again.
	reopenedTargets map[uint32]struct{}
}

func (resumeInfo *ResumeInfo) IsCompleted() bool {
	resumeInfo.RLock()
	defer resumeInfo.RUnlock()
	return resumeInfo.Completed
}

func (resumeInfo *ResumeInfo) GetSkipUnder() uint32 {
	resumeInfo.RLock()
	defer resumeInfo.RUnlock()
	return resumeInfo.SkipUnder
}

func (resumeInfo *ResumeInfo) GetDoAbove() uint32 {
	resumeInfo.RLock()
	defer resumeInfo.RUnlock()
	return resumeInfo.DoAbove
}

// GetInputsDone reports whether every target of the entry outside the ones in
// flight is done.
func (resumeInfo *ResumeInfo) GetInputsDone() bool {
	resumeInfo.RLock()
	defer resumeInfo.RUnlock()
	return resumeInfo.InputsDone
}

// MarkInputsDone records that the scan went through every input of the entry
// while some targets stay in flight because their result was lost.
func (resumeInfo *ResumeInfo) MarkInputsDone() {
	resumeInfo.Lock()
	defer resumeInfo.Unlock()
	resumeInfo.InputsDone = true
}

// FinishTarget takes index out of flight unless ReopenTarget put it back while
// the target was still running.
func (resumeInfo *ResumeInfo) FinishTarget(index uint32) {
	resumeInfo.Lock()
	defer resumeInfo.Unlock()
	if _, reopened := resumeInfo.reopenedTargets[index]; reopened {
		return
	}
	delete(resumeInfo.InFlight, index)
}

func (resumeInfo *ResumeInfo) InitInFlight() {
	resumeInfo.Lock()
	defer resumeInfo.Unlock()
	if resumeInfo.InFlight == nil {
		resumeInfo.InFlight = make(map[uint32]struct{})
	}
}

// MarkCompleted marks the entry complete unless a lost interaction result
// reopened one of its targets. It is what a spray loop calls when it finished
// its inputs, which can happen while a result that was already refused is still
// being reported, so the decision is taken under the entry's own lock.
func (resumeInfo *ResumeInfo) MarkCompleted() {
	resumeInfo.Lock()
	defer resumeInfo.Unlock()

	if resumeInfo.reopened {
		// every input was taken, only the reopened targets are unfinished
		resumeInfo.InputsDone = true
		return
	}
	resumeInfo.Completed = true
}

// ReopenTarget puts index back in flight and clears the completion of the entry,
// so the next resume runs that target again instead of skipping it. The
// completion is refused from now on: an entry that lost a result is never saved
// as done, however far the scan got.
func (resumeInfo *ResumeInfo) ReopenTarget(index uint32) {
	resumeInfo.Lock()
	defer resumeInfo.Unlock()

	// an entry that was already complete went through every input
	if resumeInfo.Completed {
		resumeInfo.InputsDone = true
	}
	resumeInfo.Completed = false
	resumeInfo.reopened = true
	if resumeInfo.InFlight == nil {
		resumeInfo.InFlight = make(map[uint32]struct{})
	}
	resumeInfo.InFlight[index] = struct{}{}
	if resumeInfo.reopenedTargets == nil {
		resumeInfo.reopenedTargets = make(map[uint32]struct{})
	}
	resumeInfo.reopenedTargets[index] = struct{}{}
}

func (resumeInfo *ResumeInfo) IsInFlight(index uint32) bool {
	resumeInfo.RLock()
	defer resumeInfo.RUnlock()
	_, ok := resumeInfo.InFlight[index]
	return ok
}

// Clone the ResumeInfo structure
func (resumeInfo *ResumeInfo) Clone() *ResumeInfo {
	resumeInfo.Lock()
	defer resumeInfo.Unlock()

	inFlight := make(map[uint32]struct{})
	for u := range resumeInfo.InFlight {
		inFlight[u] = struct{}{}
	}
	repeat := make(map[uint32]struct{})
	for u := range resumeInfo.Repeat {
		repeat[u] = struct{}{}
	}

	return &ResumeInfo{
		Completed:  resumeInfo.Completed,
		InFlight:   inFlight,
		SkipUnder:  resumeInfo.SkipUnder,
		Repeat:     repeat,
		DoAbove:    resumeInfo.DoAbove,
		InputsDone: resumeInfo.InputsDone,
	}
}

// NewResumeCfg creates a new scan progression structure
func NewResumeCfg() *ResumeCfg {
	return &ResumeCfg{
		ResumeFrom: make(map[string]*ResumeInfo),
		Current:    make(map[string]*ResumeInfo),
	}
}

// Clone the resume structure
func (resumeCfg *ResumeCfg) Clone() *ResumeCfg {
	resumeCfg.Lock()
	defer resumeCfg.Unlock()

	resumeFrom := make(map[string]*ResumeInfo)
	for id, resumeInfo := range resumeCfg.ResumeFrom {
		resumeFrom[id] = resumeInfo.Clone()
	}
	current := make(map[string]*ResumeInfo)
	for id, resumeInfo := range resumeCfg.Current {
		current[id] = resumeInfo.Clone()
	}

	return &ResumeCfg{
		ResumeFrom:   resumeFrom,
		Current:      current,
		InputsDigest: resumeCfg.InputsDigest,
	}
}

// Snapshot returns a copy of the progress for a resume file, which saves only
// ResumeFrom.
//
// A template keeps the entry that the scan loaded when the scan did nothing
// that supersedes it: it never started the template, or it started it but has
// no target in flight and hasn't completed it, as when an interrupt arrives
// while the scan still skips the targets that the loaded entry marks as done.
// A Current entry with nothing in flight says only "run from the first target",
// which is less than the loaded entry knows. Any other Current entry wins.
func (resumeCfg *ResumeCfg) Snapshot() *ResumeCfg {
	snapshot := resumeCfg.Clone()

	for id, current := range snapshot.Current {
		if _, loaded := snapshot.ResumeFrom[id]; loaded && !current.Completed && len(current.InFlight) == 0 {
			continue
		}

		snapshot.ResumeFrom[id] = current
	}

	return snapshot
}

// Clone the resume structure
func (resumeCfg *ResumeCfg) Compile() {
	resumeCfg.Lock()
	defer resumeCfg.Unlock()

	for _, resumeInfo := range resumeCfg.ResumeFrom {
		if resumeInfo.Completed && len(resumeInfo.InFlight) > 0 {
			resumeInfo.InFlight = make(map[uint32]struct{})
		}
		min := uint32(math.MaxUint32)
		max := uint32(0)
		for index := range resumeInfo.InFlight {
			if index < min {
				min = index
			}
			if index > max {
				max = index
			}
		}
		// maybe redundant but ensures we track the indexes to be repeated
		resumeInfo.Repeat = map[uint32]struct{}{}
		for index := range resumeInfo.InFlight {
			resumeInfo.Repeat[index] = struct{}{}
		}
		resumeInfo.SkipUnder = min
		// An interrupt can find a started template with no target in flight, such
		// as between two targets. Then the file doesn't say how far the scan got,
		// and skipping every target would lose the ones it never reached.
		if len(resumeInfo.InFlight) == 0 {
			resumeInfo.SkipUnder = 0
		}
		resumeInfo.DoAbove = max
	}
}

// SetInputsDigest records the digest of the input list this scan iterates, so
// the checkpoint it saves says which list its positions describe.
func (resumeCfg *ResumeCfg) SetInputsDigest(digest string) {
	resumeCfg.Lock()
	defer resumeCfg.Unlock()
	resumeCfg.InputsDigest = digest
}

// ApplyInputsDigest records the digest of the input list this run iterates and
// reports whether the saved positions were written for it. A checkpoint that
// carries no digest cannot be checked and is trusted. When the digests differ
// the saved positions describe another list, so they are dropped, and the
// number of templates whose progress was dropped is returned with the mismatch.
func (resumeCfg *ResumeCfg) ApplyInputsDigest(digest string) (dropped int, mismatch bool) {
	resumeCfg.Lock()
	defer resumeCfg.Unlock()

	mismatch = resumeCfg.InputsDigest != "" && resumeCfg.InputsDigest != digest
	if mismatch {
		dropped = len(resumeCfg.ResumeFrom)
		resumeCfg.ResumeFrom = make(map[string]*ResumeInfo)
	}
	resumeCfg.InputsDigest = digest

	return dropped, mismatch
}
