// Package scheduler hands out the (template, target) work of a scan to a fixed
// set of workers.
//
// Each target admitted to the scan keeps a cursor into the ordered list of
// templates and runs them in that order. A free worker takes the next template
// of the least advanced target whose host is under its in-flight cap. A slow
// host therefore holds at most its cap of workers and only slows itself, while
// the other targets keep going.
//
// Targets come from the input one at a time and stay in a window of active
// targets until all their templates have finished. A new target is admitted
// only when a worker is idle and no target in the window has work it may run,
// because they are all at their host's cap or have nothing left to start. On a
// short list every target fits in the window and the scan runs breadth first,
// one template at a time across them all. On a long one the window stays about
// as large as the workers can keep busy, so connections to a host stay warm,
// per-target state stays bounded and the input is read once, as it is needed.
//
// Templates are split into classes, such as headless and everything else, each
// with its own workers and per-host cap, so a class waiting on its own limit
// never holds up the others. The first class with work decides when to admit
// a target, and the others run on the targets it brings in.
package scheduler

import (
	"container/heap"
	"errors"
	"sync"
	"time"
)

// ClassConfig is the configuration of one class of templates.
type ClassConfig struct {
	// Templates is the number of templates in the class. A target runs them
	// in index order.
	Templates int
	// Workers is the number of items of the class that run at once across
	// all targets. The caller runs this many workers for the class.
	Workers int
	// HostCap is the number of items of the class that run at once on one
	// host, across all of the host's targets.
	HostCap int
	// Gate, when set, can lower a host's cap and pause it. The caller calls
	// Refresh with the host's key whenever what Gate reports for it changes.
	Gate Gate
	// Ungated, when set, reports the templates Gate doesn't hold back. They
	// still count toward HostCap and the host's items in flight.
	Ungated func(template int) bool
}

// Gate adapts the hosts of a class to how they cope with the load.
type Gate interface {
	// Limit returns the most items the host may run at once. The class's
	// HostCap still applies when it is lower.
	Limit(key string) int
	// PausedUntil returns when the host's pause ends, or zero when it is
	// not paused. A paused host starts nothing.
	PausedUntil(key string) time.Time
}

// Config is the configuration of a Scheduler.
type Config struct {
	// Classes are the classes of templates. Every target runs every template
	// of every class.
	Classes []ClassConfig
	// MaxWindow is the most targets admitted and not yet finished, counting
	// at most as many targets per host as its cap in the driving class. Zero
	// means the sum of the workers of all classes.
	MaxWindow int
	// MaxTargets is the most targets admitted and not yet finished, all of
	// them counted. Zero means 8 × MaxWindow.
	MaxTargets int
}

// ErrNoWork is returned by New when no class has both templates and workers.
var ErrNoWork = errors.New("scheduler: no class has templates and workers")

// Item is one template to run on one target.
type Item[T any] struct {
	// Target is the value the target was offered with.
	Target T
	// Class is the class of the template.
	Class int
	// Template is the index of the template in its class.
	Template int

	target *target[T]
}

// Scheduler dispatches items to workers. It is safe for concurrent use.
type Scheduler[T any] struct {
	mu      sync.Mutex
	feed    *sync.Cond // the input waits on feed for a target to be wanted
	classes []*class[T]
	hosts   map[string]*host[T]

	maxWindow int
	// driver is the class whose idle workers admit targets. The other
	// classes run on the targets it brings in, so a class that is quickly
	// done with each target, such as one headless template beside thousands
	// of http ones, does not pull in targets far ahead of the rest.
	driver     int
	maxTargets int
	// window counts the admitted targets that are not finished, at most as
	// many per host as the host may run at once in the driving class, and
	// none while it is paused. Further targets of a host could only wait for
	// that host's slots, so counting them would let one host with many
	// targets, such as a crawled list grouped by host, fill the window while
	// the workers sit idle.
	window  int
	targets int    // targets admitted and not finished
	seq     uint64 // admission order of the next target

	closed  bool // the input has no more targets
	stopped bool
}

// class is the dispatch state of one class.
type class[T any] struct {
	config ClassConfig
	cond   *sync.Cond // idle workers of the class wait on cond
	// ready holds the hosts that have an item of the class they may start
	ready hostHeap[T]
	// idle is the number of workers of the class waiting for an item
	idle int
	// pending is the number of targets with items of the class not started
	pending int
}

// host groups the targets that share a host key.
type host[T any] struct {
	key     string
	counted int // targets of the host counted in the window
	targets int // targets of the host admitted and not finished
	classes []hostClass[T]
}

// hostClass is the state of one class on one host.
type hostClass[T any] struct {
	// waiting holds the targets of the host with items of the class not
	// started, least advanced first
	waiting  targetHeap[T]
	inflight int
	readyPos int // position in the class's ready heap, -1 when not in it
}

// target is one admitted target.
type target[T any] struct {
	value    T
	host     *host[T]
	seq      uint64
	cursors  []int // next template to start, per class
	inflight int
	waiting  int // classes with templates not started
}

// New returns a Scheduler for config.
func New[T any](config Config) (*Scheduler[T], error) {
	s := &Scheduler[T]{
		hosts:     make(map[string]*host[T]),
		maxWindow: config.MaxWindow,
	}
	s.feed = sync.NewCond(&s.mu)

	workers := 0
	driver := -1
	for _, cc := range config.Classes {
		if cc.Templates < 0 || cc.Workers < 0 {
			return nil, errors.New("scheduler: negative templates or workers")
		}
		if cc.Templates > 0 && cc.Workers > 0 {
			workers += cc.Workers
			if driver < 0 {
				driver = len(s.classes)
			}
		}
		cc.HostCap = max(cc.HostCap, 1)
		c := &class[T]{config: cc}
		c.ready.class = len(s.classes)
		c.cond = sync.NewCond(&s.mu)
		s.classes = append(s.classes, c)
	}
	if workers == 0 {
		return nil, ErrNoWork
	}
	if s.maxWindow <= 0 {
		s.maxWindow = workers
	}
	s.maxTargets = config.MaxTargets
	if s.maxTargets <= 0 {
		s.maxTargets = 8 * s.maxWindow
	}
	s.driver = driver
	return s, nil
}

// runs reports whether the class has work to hand out.
func (c *class[T]) runs() bool {
	return c.config.Templates > 0 && c.config.Workers > 0
}

// Offer admits a target whose host is hostKey. It blocks until the scheduler
// wants another target, and reports false when the scheduler was stopped and
// the target was not admitted.
func (s *Scheduler[T]) Offer(value T, hostKey string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	for !s.stopped && !s.wantsTarget() {
		s.feed.Wait()
	}
	if s.stopped {
		return false
	}

	h, ok := s.hosts[hostKey]
	if !ok {
		h = &host[T]{key: hostKey, classes: make([]hostClass[T], len(s.classes))}
		for i := range h.classes {
			h.classes[i].readyPos = -1
		}
		s.hosts[hostKey] = h
	}
	t := &target[T]{
		value:   value,
		host:    h,
		seq:     s.seq,
		cursors: make([]int, len(s.classes)),
	}
	s.seq++
	h.targets++
	s.recount(h)
	s.targets++

	for i, c := range s.classes {
		if !c.runs() {
			continue
		}
		t.waiting++
		c.pending++
		hc := &h.classes[i]
		heap.Push(&hc.waiting, &heapEntry[T]{target: t, class: i})
		s.update(i, h)
	}
	return true
}

// wantsTarget reports whether a worker of the driving class is idle with
// nothing it may start and the window has room for another target. The
// caller holds s.mu.
func (s *Scheduler[T]) wantsTarget() bool {
	c := s.classes[s.driver]
	return s.window < s.maxWindow && s.targets < s.maxTargets && c.idle > 0 && c.ready.Len() == 0
}

// recount sets how many targets of host h the window counts: as many as the
// host may run at once in the driving class, which its gate can lower or set
// to none while it is paused. The caller holds s.mu.
func (s *Scheduler[T]) recount(h *host[T]) {
	counted := min(h.targets, s.hostLimit(s.classes[s.driver], h.key))
	s.window += counted - h.counted
	h.counted = counted
}

// CloseInput tells the scheduler no more targets will be offered. Workers
// return once the targets already admitted have nothing left to start.
func (s *Scheduler[T]) CloseInput() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for _, c := range s.classes {
		c.cond.Broadcast()
	}
}

// Stop ends the dispatch: Next returns false and Offer stops waiting. Items
// already handed out must still be passed to Done.
func (s *Scheduler[T]) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = true
	s.feed.Broadcast()
	for _, c := range s.classes {
		c.cond.Broadcast()
	}
}

// Next blocks until there is an item of class to run, and reports false when
// there will be none: the input is closed and every admitted target has
// started all its templates of the class, or the scheduler was stopped.
func (s *Scheduler[T]) Next(class int) (Item[T], bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	c := s.classes[class]
	for {
		if s.stopped || !c.runs() {
			return Item[T]{}, false
		}
		if c.ready.Len() > 0 {
			return s.take(class), true
		}
		if s.closed && c.pending == 0 {
			return Item[T]{}, false
		}
		c.idle++
		if s.wantsTarget() {
			s.feed.Signal()
		}
		c.cond.Wait()
		c.idle--
	}
}

// take starts the next item of the class from its least advanced ready host.
// The caller holds s.mu and has checked that a host is ready.
func (s *Scheduler[T]) take(class int) Item[T] {
	c := s.classes[class]
	h := c.ready.hosts[0]
	hc := &h.classes[class]
	t := hc.waiting[0].target

	template := t.cursors[class]
	t.cursors[class]++
	if t.cursors[class] >= c.config.Templates {
		heap.Pop(&hc.waiting)
		t.waiting--
		c.pending--
		if s.closed && c.pending == 0 {
			// the idle workers of the class have nothing left to wait for
			c.cond.Broadcast()
		}
	} else {
		heap.Fix(&hc.waiting, 0)
	}
	hc.inflight++
	t.inflight++
	s.update(class, h)

	// update wakes one worker when a host becomes ready, so each worker that
	// takes an item passes the wake on while work is left, and asks for a
	// target once none is
	if c.ready.Len() > 0 && c.idle > 0 {
		c.cond.Signal()
	}
	if s.wantsTarget() {
		s.feed.Signal()
	}

	return Item[T]{Target: t.value, Class: class, Template: template, target: t}
}

// Done records the end of item, which Next returned. It reports whether the
// item was the last of its target, which then leaves the window, and whether
// it was the last of its host, whose key is then free for other state to be
// dropped.
func (s *Scheduler[T]) Done(item Item[T]) (targetDone, hostDone bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	t := item.target
	h := t.host
	h.classes[item.Class].inflight--
	t.inflight--
	s.update(item.Class, h)

	if t.inflight > 0 || t.waiting > 0 {
		return false, false
	}
	h.targets--
	s.targets--
	s.recount(h)
	if h.targets == 0 {
		delete(s.hosts, h.key)
	}
	if s.wantsTarget() {
		s.feed.Signal()
	}
	return true, h.targets == 0
}

// Refresh re-reads what the gates report for the host with key, so a host
// that was paused or at its limit gets work again as soon as it may.
func (s *Scheduler[T]) Refresh(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.hosts[key]
	if !ok {
		return
	}
	for class, c := range s.classes {
		if c.config.Gate != nil {
			s.update(class, h)
		}
	}
	s.recount(h)
	if s.wantsTarget() {
		s.feed.Signal()
	}
}

// update puts host h in or out of the ready heap of class to match whether it
// may start an item, and wakes a worker of the class when it became ready.
// The caller holds s.mu.
func (s *Scheduler[T]) update(class int, h *host[T]) {
	c := s.classes[class]
	hc := &h.classes[class]
	ready := false
	if hc.waiting.Len() > 0 {
		limit := c.config.HostCap
		// the host's next item is the least advanced target's next template
		next := hc.waiting[0].target
		if c.config.Ungated == nil || !c.config.Ungated(next.cursors[class]) {
			limit = s.hostLimit(c, h.key)
		}
		ready = hc.inflight < limit
	}
	switch {
	case ready && hc.readyPos < 0:
		heap.Push(&c.ready, h)
		c.cond.Signal()
	case ready:
		// its least advanced target may have changed
		heap.Fix(&c.ready, hc.readyPos)
	case hc.readyPos >= 0:
		heap.Remove(&c.ready, hc.readyPos)
	}
}

// hostLimit returns how many items of class c the host with key may run at
// once, and 0 while the host is paused. The caller holds s.mu.
func (s *Scheduler[T]) hostLimit(c *class[T], key string) int {
	limit := c.config.HostCap
	if c.config.Gate == nil {
		return limit
	}
	if until := c.config.Gate.PausedUntil(key); !until.IsZero() {
		return 0
	}
	if gated := c.config.Gate.Limit(key); gated > 0 && gated < limit {
		limit = gated
	}
	return limit
}

// Targets returns the number of targets admitted and not finished.
func (s *Scheduler[T]) Targets() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.targets
}

// heapEntry is a target in a host's waiting heap of one class.
type heapEntry[T any] struct {
	target *target[T]
	class  int
}

// targetHeap orders the targets of a host in one class, least advanced first
// and then in admission order.
type targetHeap[T any] []*heapEntry[T]

func (q targetHeap[T]) Len() int { return len(q) }
func (q targetHeap[T]) Less(i, j int) bool {
	return before(q[i].target, q[j].target, q[i].class)
}
func (q targetHeap[T]) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *targetHeap[T]) Push(x any)   { *q = append(*q, x.(*heapEntry[T])) }
func (q *targetHeap[T]) Pop() any {
	old := *q
	n := len(old)
	e := old[n-1]
	old[n-1] = nil
	*q = old[:n-1]
	return e
}

// before reports whether target a should start its next template of class
// before target b does.
func before[T any](a, b *target[T], class int) bool {
	if a.cursors[class] != b.cursors[class] {
		return a.cursors[class] < b.cursors[class]
	}
	return a.seq < b.seq
}

// hostHeap orders the ready hosts of one class by their least advanced target.
type hostHeap[T any] struct {
	class int
	hosts []*host[T]
}

func (q *hostHeap[T]) Len() int { return len(q.hosts) }
func (q *hostHeap[T]) Less(i, j int) bool {
	a := q.hosts[i].classes[q.class].waiting[0].target
	b := q.hosts[j].classes[q.class].waiting[0].target
	return before(a, b, q.class)
}
func (q *hostHeap[T]) Swap(i, j int) {
	q.hosts[i], q.hosts[j] = q.hosts[j], q.hosts[i]
	q.hosts[i].classes[q.class].readyPos = i
	q.hosts[j].classes[q.class].readyPos = j
}
func (q *hostHeap[T]) Push(x any) {
	h := x.(*host[T])
	h.classes[q.class].readyPos = len(q.hosts)
	q.hosts = append(q.hosts, h)
}
func (q *hostHeap[T]) Pop() any {
	n := len(q.hosts)
	h := q.hosts[n-1]
	q.hosts[n-1] = nil
	h.classes[q.class].readyPos = -1
	q.hosts = q.hosts[:n-1]
	return h
}
