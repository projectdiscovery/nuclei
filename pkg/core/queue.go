package core

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/core/scheduler"
	"github.com/projectdiscovery/nuclei/v3/pkg/input/provider"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
)

// queueResumeID keys the progress of a queue scan among the template IDs of
// the resume file. A template ID can't hold an @, so it never collides.
const queueResumeID = "@queue"

// The classes of templates the queue scheduler runs, each with its own
// workers and per-host cap.
const (
	queueClassDefault = iota
	queueClassHeadless
	queueClassCount
)

// queueTarget is one target of a queue scan.
type queueTarget struct {
	value *contextargs.MetaInput
	// position is the index of the target in the input, which the resume
	// file records
	position uint32
	// reported is set once a skip event stands for the target's own address
	reported atomic.Bool
	// hostKey is the host whose cap and limit the target shares
	hostKey string
}

// executeQueue runs templatesList on every target with the queue scheduler
// (see package scheduler).
//
// Every target runs the templates of each class in list order; headless
// templates are a class of their own, so list order doesn't hold across the
// two classes. A free worker takes the next
// template of the least advanced target whose host is under its cap, so a slow
// host holds at most its cap of workers and the rest of the scan keeps going.
// The input is read once, and a target is read only when the workers run out
// of other work, so the scan holds a window of active targets rather than the
// whole list.
//
// Concurrency maps onto the existing options: -c × -bs workers in total, the
// same total as template-spray, and at most -c templates in flight per host.
// The headless options size headless templates the same way. They are read
// once when the scan starts, so a template threads provider that changes
// later doesn't resize a running queue scan.
func (e *Engine) executeQueue(ctx context.Context, templatesList []*templates.Template, target provider.InputProvider) *atomic.Bool {
	results := &atomic.Bool{}

	var classes [queueClassCount][]*templates.Template
	// ungated marks the default templates the per-host limit doesn't hold
	var ungated []bool
	for _, tpl := range templatesList {
		class := queueClassDefault
		if tpl.Type() == types.HeadlessProtocol {
			class = queueClassHeadless
		} else {
			ungated = append(ungated, queueUngated(tpl, e.options.OfflineHTTP))
		}
		classes[class] = append(classes[class], tpl)
	}

	threads := max(1, e.options.CurrentTemplateThreads())
	headlessThreads := max(1, e.options.HeadlessTemplateThreads)
	config := scheduler.Config{Classes: []scheduler.ClassConfig{
		queueClassDefault: {
			Templates: len(classes[queueClassDefault]),
			Workers:   threads * max(1, e.options.BulkSize),
			HostCap:   threads,
		},
		// headless templates load pages in a browser, which the per-host
		// limit doesn't see, so they keep their fixed cap
		queueClassHeadless: {
			Templates: len(classes[queueClassHeadless]),
			Workers:   headlessThreads * max(1, e.options.HeadlessBulkSize),
			HostCap:   headlessThreads,
		},
	}}
	// The per-host limit starts low until a host answers, follows how the
	// host copes, and pauses it when it throttles.
	var limit *hostlimit.Controller
	if e.executerOpts != nil && e.executerOpts.QueueHostLimit != nil {
		limit = e.executerOpts.QueueHostLimit
		config.Classes[queueClassDefault].Gate = limit
		// templates that never report an answer would stay at the limit's
		// starting value, so they keep the fixed cap
		config.Classes[queueClassDefault].Ungated = func(template int) bool { return ungated[template] }
	}
	sched, err := scheduler.New[*queueTarget](config)
	if err != nil {
		// no templates to run
		return results
	}
	defer limit.Subscribe(sched.Refresh)()
	if e.Logger != nil {
		e.Logger.Verbose().Msgf("Scan strategy: queue (%d workers, %d templates in flight per host)",
			config.Classes[queueClassDefault].Workers, config.Classes[queueClassDefault].HostCap)
	}

	// Targets before the lowest one in flight at the interrupt are done. The
	// ones in flight run again in full.
	currentInfo, resumeFromInfo := e.runResumeInfo(queueResumeID)
	// the window indexes this run's target list, as it does for the other
	// strategies
	resumeFromInfo = e.resumeWindowOrNone(queueResumeID, target.Count(), resumeFromInfo)

	stop := context.AfterFunc(ctx, sched.Stop)
	defer stop()

	var workers sync.WaitGroup
	for class, cc := range config.Classes {
		if cc.Templates == 0 {
			continue
		}
		for range cc.Workers {
			workers.Add(1)
			go func() {
				defer workers.Done()
				for {
					item, ok := sched.Next(class)
					if !ok {
						return
					}
					e.runQueueItem(ctx, classes[class][item.Template], item.Target, results)
					targetDone, hostDone := sched.Done(item)
					// A target that cancellation cut off didn't finish. It stays
					// in flight, so the resumed scan runs it again.
					if targetDone && ctx.Err() == nil {
						currentInfo.Lock()
						delete(currentInfo.InFlight, item.Target.position)
						currentInfo.Unlock()
					}
					if hostDone {
						limit.Forget(item.Target.hostKey)
					}
				}
			}()
		}
	}

	var position uint32
	target.Iterate(func(value *contextargs.MetaInput) bool {
		if ctx.Err() != nil {
			return false
		}
		current := position
		position++

		if resumeFromInfo.IsCompleted() || current < resumeFromInfo.GetSkipUnder() {
			e.options.Logger.Debug().Msgf("Skipping %q: Resume - Target already processed", value.Input)
			e.tasksDone(int64(getSelectedCount(templatesList, e.selectionFor(value))))
			return true
		}

		currentInfo.Lock()
		currentInfo.InFlight[current] = struct{}{}
		currentInfo.Unlock()

		// Offer waits until the workers want another target
		key := queueHostKey(value)
		return sched.Offer(&queueTarget{value: value, position: current, hostKey: key}, key)
	})
	sched.CloseInput()
	workers.Wait()

	if stats := limit.Stats(); stats.Throttled > 0 && e.Logger != nil {
		e.Logger.Verbose().Msgf("Hosts that throttled: %d (%d throttling answers, %d requests resent, %s paused in all)",
			stats.Hosts, stats.Throttled, stats.Resent, stats.Paused.Round(time.Second))
	}

	// A cancelled scan never offered the remaining targets, so it isn't
	// complete.
	if ctx.Err() == nil {
		currentInfo.Lock()
		currentInfo.Completed = true
		currentInfo.Unlock()
	}
	return results
}

// runQueueItem runs template on the target of one queue item.
func (e *Engine) runQueueItem(ctx context.Context, template *templates.Template, target *queueTarget, results *atomic.Bool) {
	if ctx.Err() != nil {
		return
	}
	value := target.value
	if !e.inScope(template, value) {
		return
	}

	// A target whose own address is down gets one event, not one per template
	// (#7049). That address stays down, so after the event the templates that
	// send only to the target are skipped without one.
	if target.reported.Load() && sendsOnlyToTarget(template) {
		e.tasksDone(1)
		return
	}
	if down, perTemplate := e.hostDown(ctx, template, value); down {
		e.tasksDone(1)
		// templates of the same target run at once, so only the first to see
		// the target's own address down reports it
		if perTemplate || target.reported.CompareAndSwap(false, true) {
			e.reportUnresponsive(template, value)
		}
		return
	}

	if template.Type() != types.HeadlessProtocol {
		if err := e.options.AcquireTemplateThread(ctx); err != nil {
			return
		}
		defer e.options.ReleaseTemplateThread()
	}

	match, err := e.executeTemplateOnInput(ctx, template, value)
	if err != nil {
		e.options.Logger.Warning().Msgf("[%s] Could not execute step on %s: %s\n", template.ID, value.Input, err)
	}
	results.CompareAndSwap(false, match)
}

// queueUngated reports whether every request of tpl is of a protocol that
// never reports an answer to the per-host limit: dns, file, code, whois, or
// http read from files with -passive.
func queueUngated(tpl *templates.Template, offlineHTTP bool) bool {
	if tpl.HasHTTPRequest() && !offlineHTTP {
		return false
	}
	if tpl.HasHeadlessRequest() || tpl.HasNetworkRequest() || tpl.HasSSLRequest() ||
		tpl.HasWebsocketRequest() || tpl.HasJavascriptRequest() || tpl.HasWorkflows() {
		return false
	}
	return tpl.HasDNSRequest() || tpl.HasFileRequest() || tpl.HasCodeRequest() ||
		tpl.HasWHOISRequest() || tpl.HasHTTPRequest()
}

// queueHostKey returns the host a target's per-host cap applies to: the
// address it is pinned to, or else its hostname, whatever the scheme, port
// or path. The per-host limit uses the same key.
func queueHostKey(value *contextargs.MetaInput) string {
	// a target that names no host, such as a file path, is a host of its own
	if key := hostlimit.Key(value.Input, value.CustomIP); key != "" {
		return key
	}
	return value.Input
}
