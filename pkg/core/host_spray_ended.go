package core

import (
	"sync"

	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	generalTypes "github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// hostSprayEnded tracks the templates of a host-spray run that ended on every
// target, so the run saves them as completed, as template-spray does for each
// template, and a resumed scan skips them. Host-spray saves a position per
// target, and a run of a few targets starts them all at once, so an interrupt
// finds every target in flight and the positions alone say nothing about the
// templates that ended.
//
// Only the run that tracks the host-spray progress, the first of the scan,
// keeps this state. For any other run every method does nothing, and no
// template is skipped.
type hostSprayEnded struct {
	engine  *Engine
	tracked bool

	mu      sync.Mutex
	targets int            // targets the run took
	resumed int            // targets it took that the loaded progress marks as done
	all     bool           // the run took every target
	ends    map[string]int // targets each template ended on
	saved   map[string]struct{}
	ids     []string
}

// newHostSprayEnded returns the tracker of a run whose progress is current.
func newHostSprayEnded(e *Engine, current *generalTypes.ResumeInfo) *hostSprayEnded {
	cfg := e.executerOpts.ResumeCfg
	cfg.RLock()
	tracked := cfg.Current[hostSprayResumeID] == current
	cfg.RUnlock()

	return &hostSprayEnded{
		engine:  e,
		tracked: tracked,
		ends:    make(map[string]int),
		saved:   make(map[string]struct{}),
	}
}

// pending splits list into the templates to run and the ones that the loaded
// progress marks as completed: they ended on every target of the scan it was
// saved by, whichever strategy that scan used. Its entries for the other
// templates are positions of a strategy that tracks templates by target, which
// this run doesn't use, so those templates run on every target.
func (h *hostSprayEnded) pending(list []*templates.Template) (run, skipped []*templates.Template) {
	if !h.tracked {
		return list, nil
	}

	cfg := h.engine.executerOpts.ResumeCfg
	cfg.RLock()
	defer cfg.RUnlock()

	for _, tpl := range list {
		if loaded, ok := cfg.ResumeFrom[tpl.ID]; ok && loaded.IsCompleted() {
			skipped = append(skipped, tpl)

			continue
		}

		run = append(run, tpl)
		h.ids = append(h.ids, tpl.ID)
	}

	return run, skipped
}

// targetTaken records a target that the run runs.
func (h *hostSprayEnded) targetTaken() {
	if !h.tracked {
		return
	}

	h.mu.Lock()
	h.targets++
	h.mu.Unlock()
}

// targetSkipped records a target that the loaded progress marks as done: every
// template ended on it.
func (h *hostSprayEnded) targetSkipped() {
	if !h.tracked {
		return
	}

	h.mu.Lock()
	h.targets++
	h.resumed++
	h.mu.Unlock()
}

// templateEnded records that tpl ended on one more target.
func (h *hostSprayEnded) templateEnded(tpl *templates.Template) {
	if !h.tracked {
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	h.ends[tpl.ID]++
	h.saveLocked(tpl.ID)
}

// allTaken records that the run took every target.
func (h *hostSprayEnded) allTaken() {
	if !h.tracked {
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	h.all = true

	for _, id := range h.ids {
		h.saveLocked(id)
	}
}

// saveLocked saves id as completed once the run took every target and the
// template ended on each of them. An input list without targets ran nothing.
func (h *hostSprayEnded) saveLocked(id string) {
	if !h.all || h.targets == 0 || h.ends[id]+h.resumed < h.targets {
		return
	}

	if _, done := h.saved[id]; done {
		return
	}

	h.saved[id] = struct{}{}

	cfg := h.engine.executerOpts.ResumeCfg
	cfg.Lock()
	defer cfg.Unlock()

	current, _ := resumeInfoLocked(cfg, id)
	current.Lock()
	current.Completed = true
	current.Unlock()
}
