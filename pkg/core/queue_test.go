package core

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/code"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostlimit"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/file"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/headless"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/whois"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types/scanstrategy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// heldExecuter blocks every run on the gated input until release is closed,
// and counts the runs on the other inputs.
type heldExecuter struct {
	gated   string
	held    chan struct{}
	once    sync.Once
	release chan struct{}
	others  *atomic.Int32
}

func (g *heldExecuter) Compile() error { return nil }
func (g *heldExecuter) Requests() int  { return 1 }
func (g *heldExecuter) Execute(ctx *scan.ScanContext) (bool, error) {
	if ctx.Input.MetaInput.Input == g.gated {
		g.once.Do(func() { close(g.held) })
		select {
		case <-g.release:
		case <-ctx.Context().Done():
		}
		return false, nil
	}
	g.others.Add(1)
	return false, nil
}
func (g *heldExecuter) ExecuteWithResults(*scan.ScanContext) ([]*output.ResultEvent, error) {
	return nil, nil
}

// countingTargets counts the inputs the scan has taken.
type countingTargets struct {
	*fakeTargetProvider
	taken atomic.Int32
}

func (c *countingTargets) Iterate(callback func(*contextargs.MetaInput) bool) {
	c.fakeTargetProvider.Iterate(func(value *contextargs.MetaInput) bool {
		c.taken.Add(1)
		return callback(value)
	})
}

// runQueueScan starts a queue scan of templatesList on targets and returns a
// channel closed when it ends.
func runQueueScan(ctx context.Context, engine *Engine, templatesList []*templates.Template, targets *fakeTargetProvider) chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		engine.ExecuteScanWithOpts(ctx, templatesList, targets, true)
	}()
	return done
}

func heldTemplates(executer *heldExecuter, n int) []*templates.Template {
	list := make([]*templates.Template, n)
	for i := range list {
		//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
		list[i] = &templates.Template{ID: string(rune('a' + i)), Path: string(rune('a' + i)), TotalRequests: 1, Executer: executer}
	}
	return list
}

// A host whose templates hang holds only its cap of workers: the other
// targets run every template in the meantime. Template-spray would hold
// every template's slot until the slow host answered.
func TestQueueSlowHostOnlySlowsItself(t *testing.T) {
	engine, recorder := newTaskEngine(scanstrategy.Queue, nil, nil, nil)
	executer := &heldExecuter{gated: "slow", held: make(chan struct{}), release: make(chan struct{}), others: &atomic.Int32{}}
	inputs := []string{"slow", "f1", "f2", "f3", "f4", "f5"}
	done := runQueueScan(t.Context(), engine, heldTemplates(executer, 4), targetsOf(inputs...))

	require.Eventually(t, func() bool { return executer.others.Load() == 4*5 }, 5*time.Second, time.Millisecond,
		"every template ran on the fast targets while the slow one held its items")
	close(executer.release)
	<-done
	assert.Equal(t, recorder.total.Load(), recorder.done.Load(), "tasks that didn't end")
}

// Targets are read only as workers need them, so a scan holds a window of
// active targets rather than the whole list.
func TestQueueReadsTargetsAsNeeded(t *testing.T) {
	engine, _ := newTaskEngine(scanstrategy.Queue, nil, nil, nil)
	// -c 1 -bs 2: two workers, one template in flight per host
	engine.options.TemplateThreads = 1
	onA := &heldExecuter{gated: "a", held: make(chan struct{}), release: make(chan struct{}), others: &atomic.Int32{}}
	onB := &heldExecuter{gated: "b", held: make(chan struct{}), release: make(chan struct{}), others: &atomic.Int32{}}
	targets := &countingTargets{fakeTargetProvider: targetsOf("a", "b", "c", "d", "e", "f")}
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	tpls := []*templates.Template{{ID: "x", Path: "x", TotalRequests: 1, Executer: &pairExecuter{a: onA, b: onB}}}

	done := make(chan struct{})
	go func() {
		defer close(done)
		engine.ExecuteScanWithOpts(t.Context(), tpls, targets, true)
	}()
	<-onA.held
	<-onB.held

	// both workers are held on a and b, so the input reads c and waits in its
	// offer, reading nothing further
	require.Eventually(t, func() bool { return targets.taken.Load() == 3 }, 5*time.Second, time.Millisecond,
		"the input read the next target")
	assert.Never(t, func() bool { return targets.taken.Load() > 3 }, 50*time.Millisecond, 5*time.Millisecond,
		"targets read while both workers were held")

	close(onA.release)
	close(onB.release)
	<-done
	assert.Equal(t, int32(6), targets.taken.Load(), "targets read")
}

// pairExecuter sends a run on input a to executer a, on b to b, and runs
// the rest at once.
type pairExecuter struct{ a, b *heldExecuter }

func (p *pairExecuter) Compile() error { return nil }
func (p *pairExecuter) Requests() int  { return 1 }
func (p *pairExecuter) Execute(ctx *scan.ScanContext) (bool, error) {
	switch ctx.Input.MetaInput.Input {
	case p.a.gated:
		return p.a.Execute(ctx)
	case p.b.gated:
		return p.b.Execute(ctx)
	}
	return false, nil
}
func (p *pairExecuter) ExecuteWithResults(*scan.ScanContext) ([]*output.ResultEvent, error) {
	return nil, nil
}

// Headless templates have their own workers, so a hung headless template
// does not hold up the others.
func TestQueueHeadlessHasItsOwnWorkers(t *testing.T) {
	engine, recorder := newTaskEngine(scanstrategy.Queue, nil, nil, nil)
	headlessExecuter := &heldExecuter{gated: "a", held: make(chan struct{}), release: make(chan struct{}), others: &atomic.Int32{}}
	others := &atomic.Int32{}
	httpExecuter := &heldExecuter{gated: "never", held: make(chan struct{}), release: make(chan struct{}), others: others}

	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	tpls := []*templates.Template{
		{ID: "hl", Path: "hl", TotalRequests: 1, Executer: headlessExecuter, RequestsHeadless: []*headless.Request{{}}},
		{ID: "x", Path: "x", TotalRequests: 1, Executer: httpExecuter},
		{ID: "y", Path: "y", TotalRequests: 1, Executer: httpExecuter},
	}
	done := runQueueScan(t.Context(), engine, tpls, targetsOf("a", "b", "c"))

	<-headlessExecuter.held
	require.Eventually(t, func() bool { return others.Load() == 2*3 }, 5*time.Second, time.Millisecond,
		"every other template ran while the headless one was held")
	close(headlessExecuter.release)
	<-done
	assert.Equal(t, int32(2), headlessExecuter.others.Load(), "headless runs on the other targets")
	assert.Equal(t, recorder.total.Load(), recorder.done.Load(), "tasks that didn't end")
}

// Cancelling the scan releases the workers and the input.
func TestQueueStopsOnCancel(t *testing.T) {
	engine := newCancelTestEngine()
	engine.options.ScanStrategy = scanstrategy.Queue.String()
	gate := &gateExecuter{started: make(chan struct{})}
	//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
	tpls := []*templates.Template{{ID: "a", Executer: gate}, {ID: "b", Executer: &gateExecuter{started: make(chan struct{})}}}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		engine.executeQueue(ctx, tpls, targetsOf("a", "b", "c"))
	}()

	select {
	case <-gate.started:
	case <-time.After(2 * time.Second):
		t.Fatal("first template did not start")
	}
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("executeQueue stayed blocked after cancel")
	}
}

func TestQueueHostKey(t *testing.T) {
	tests := []struct {
		input, customIP, want string
	}{
		{input: "example.com", want: "example.com"},
		{input: "https://Example.com/path?q=1", want: "example.com"},
		{input: "http://example.com:8080", want: "example.com"},
		{input: "example.com:22", want: "example.com"},
		{input: "10.0.0.1:443", want: "10.0.0.1"},
		{input: "https://[::1]:8443/", want: "::1"},
		{input: "[::1]", want: "::1"},
		{input: "https://user:pass@example.com:8443", want: "example.com"},
		{input: "example.com/r?u=http://other.test", want: "example.com"},
		{input: "https://example.com", customIP: "10.0.0.2", want: "10.0.0.2"},
		// a path names no host, so each file is a host of its own
		{input: "/tmp/a.txt", want: "/tmp/a.txt"},
		{input: "/tmp/b.txt", want: "/tmp/b.txt"},
	}
	for _, test := range tests {
		//nolint:exhaustruct,exhaustruct_v5 // only the input and its pinned address matter
		value := &contextargs.MetaInput{Input: test.input, CustomIP: test.customIP}
		assert.Equal(t, test.want, queueHostKey(value), "host of %q pinned to %q", test.input, test.customIP)
	}
}

// concurrentExecuter counts the runs in flight and holds each until the
// others have joined it or the wait ends.
type concurrentExecuter struct {
	running, peak atomic.Int32
	want          int32
}

func (c *concurrentExecuter) Compile() error { return nil }
func (c *concurrentExecuter) Requests() int  { return 1 }
func (c *concurrentExecuter) Execute(ctx *scan.ScanContext) (bool, error) {
	now := c.running.Add(1)
	defer c.running.Add(-1)
	for {
		if p := c.peak.Load(); now <= p || c.peak.CompareAndSwap(p, now) {
			break
		}
	}
	deadline := time.After(time.Second)
	for c.running.Load() < c.want {
		select {
		case <-deadline:
			return false, nil
		case <-ctx.Context().Done():
			return false, nil
		case <-time.After(time.Millisecond):
		}
	}
	return false, nil
}
func (c *concurrentExecuter) ExecuteWithResults(*scan.ScanContext) ([]*output.ResultEvent, error) {
	return nil, nil
}

// Templates of protocols that never report an answer to the per-host limit
// run up to -c at a time on a host, not at the limit's starting value of 2
// for the whole scan.
func TestQueueUnreportingProtocolsKeepToTheFixedCap(t *testing.T) {
	tests := []struct {
		name    string
		offline bool
		set     func(*templates.Template)
	}{
		{name: "file", set: func(tpl *templates.Template) { tpl.RequestsFile = []*file.Request{{}} }},
		{name: "dns", set: func(tpl *templates.Template) { tpl.RequestsDNS = []*dns.Request{{}} }},
		{name: "code", set: func(tpl *templates.Template) { tpl.RequestsCode = []*code.Request{{}} }},
		{name: "whois", set: func(tpl *templates.Template) { tpl.RequestsWHOIS = []*whois.Request{{}} }},
		{name: "offline http", offline: true, set: func(tpl *templates.Template) { tpl.RequestsHTTP = []*http.Request{{}} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			engine, _ := newTaskEngine(scanstrategy.Queue, nil, nil, nil)
			engine.options.TemplateThreads = 4
			engine.options.OfflineHTTP = test.offline
			engine.executerOpts.QueueHostLimit = hostlimit.ForOptions(engine.options)
			require.NotNil(t, engine.executerOpts.QueueHostLimit)

			executer := &concurrentExecuter{want: 4}
			list := make([]*templates.Template, 4)
			for i := range list {
				//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
				list[i] = &templates.Template{
					ID: string(rune('a' + i)), Path: string(rune('a' + i)), TotalRequests: 1, Executer: executer,
				}
				test.set(list[i])
			}
			<-runQueueScan(t.Context(), engine, list, targetsOf("/tmp/a.txt"))
			assert.Equal(t, int32(4), executer.peak.Load(), "%s templates on one target ran at once", test.name)
		})
	}
}

// A template with a request that reports its answers stays under the
// per-host limit, even when its first protocol is dns.
func TestQueueMixedTemplatesStayGated(t *testing.T) {
	engine, _ := newTaskEngine(scanstrategy.Queue, nil, nil, nil)
	engine.options.TemplateThreads = 4
	engine.executerOpts.QueueHostLimit = hostlimit.ForOptions(engine.options)
	require.NotNil(t, engine.executerOpts.QueueHostLimit)

	executer := &concurrentExecuter{want: 4}
	list := make([]*templates.Template, 4)
	for i := range list {
		//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
		list[i] = &templates.Template{
			ID: string(rune('a' + i)), Path: string(rune('a' + i)), TotalRequests: 2, Executer: executer,
			RequestsDNS: []*dns.Request{{}}, RequestsHTTP: []*http.Request{{}},
		}
	}
	<-runQueueScan(t.Context(), engine, list, targetsOf("https://example.com"))
	assert.Equal(t, int32(hostlimit.DefaultInitialLimit), executer.peak.Load(), "dns and http templates on a host that never answered")
}

// Templates the per-host limit doesn't hold share -c per host with the
// others, so a mixed scan runs at most -c templates on a host.
func TestQueueUngatedTemplatesShareTheHostCap(t *testing.T) {
	engine, _ := newTaskEngine(scanstrategy.Queue, nil, nil, nil)
	engine.options.TemplateThreads = 4
	engine.executerOpts.QueueHostLimit = hostlimit.ForOptions(engine.options)
	require.NotNil(t, engine.executerOpts.QueueHostLimit)

	executer := &concurrentExecuter{want: 8}
	list := make([]*templates.Template, 8)
	for i := range list {
		//nolint:exhaustruct,exhaustruct_v5 // zero values are the defaults
		list[i] = &templates.Template{
			ID: string(rune('a' + i)), Path: string(rune('a' + i)), TotalRequests: 1, Executer: executer,
		}
		if i < 4 {
			list[i].RequestsDNS = []*dns.Request{{}}
		} else {
			list[i].RequestsHTTP = []*http.Request{{}}
		}
	}
	<-runQueueScan(t.Context(), engine, list, targetsOf("https://example.com"))
	assert.LessOrEqual(t, executer.peak.Load(), int32(4), "templates in flight on one host")
}
