package scheduler

import (
	"fmt"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type offer struct {
	value string
	host  string
}

// feed offers targets in order from a goroutine and closes the input after
// the last one. The returned channel is closed once the feeder returns.
func feed(s *Scheduler[string], targets ...offer) chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer s.CloseInput()
		for _, t := range targets {
			if !s.Offer(t.value, t.host) {
				return
			}
		}
	}()
	return done
}

// distinct returns n targets on n different hosts.
func distinct(n int) []offer {
	targets := make([]offer, n)
	for i := range targets {
		targets[i] = offer{value: fmt.Sprintf("t%d", i), host: fmt.Sprintf("h%d", i)}
	}
	return targets
}

func newScheduler(t *testing.T, config Config) *Scheduler[string] {
	t.Helper()
	s, err := New[string](config)
	require.NoError(t, err)
	return s
}

// next calls s.Next in a goroutine and fails the test when it does not
// return within a second.
func next(t *testing.T, s *Scheduler[string], class int) (Item[string], bool) {
	t.Helper()
	type result struct {
		item Item[string]
		ok   bool
	}
	ch := make(chan result, 1)
	go func() {
		item, ok := s.Next(class)
		ch <- result{item, ok}
	}()
	select {
	case r := <-ch:
		return r.item, r.ok
	case <-time.After(time.Second):
		t.Fatal("Next did not return")
		return Item[string]{}, false
	}
}

// finished returns whether Done reported the item's target finished.
func finished(targetDone, _ bool) bool { return targetDone }

func label(item Item[string]) string {
	return fmt.Sprintf("%s:%d:%d", item.Target, item.Class, item.Template)
}

func TestNewWithoutWork(t *testing.T) {
	_, err := New[string](Config{Classes: []ClassConfig{{Templates: 0, Workers: 4}, {Templates: 3, Workers: 0}}})
	assert.ErrorIs(t, err, ErrNoWork)
}

// Every template of every class runs exactly once on every target, and no
// class or host ever has more in flight than its limits, whatever the timing.
func TestEveryItemOnceWithinLimits(t *testing.T) {
	for run := range 40 {
		rng := rand.New(rand.NewPCG(uint64(run), 7))
		config := Config{
			Classes: []ClassConfig{
				{Templates: 1 + rng.IntN(12), Workers: 1 + rng.IntN(16), HostCap: 1 + rng.IntN(5)},
				{Templates: rng.IntN(4), Workers: 1 + rng.IntN(3), HostCap: 1 + rng.IntN(2)},
			},
			MaxWindow: rng.IntN(10),
		}
		hosts := 1 + rng.IntN(8)
		targets := make([]offer, 1+rng.IntN(30))
		for i := range targets {
			targets[i] = offer{value: fmt.Sprintf("t%d", i), host: fmt.Sprintf("h%d", rng.IntN(hosts))}
		}
		hostOf := make(map[string]string, len(targets))
		for _, target := range targets {
			hostOf[target.value] = target.host
		}

		t.Run(fmt.Sprint(run), func(t *testing.T) {
			s := newScheduler(t, config)
			maxWindow := config.MaxWindow
			if maxWindow == 0 {
				for _, c := range config.Classes {
					if c.Templates > 0 {
						maxWindow += c.Workers
					}
				}
			}
			maxTargets := 8 * maxWindow

			var (
				mu         sync.Mutex
				seen       = map[string]int{}
				perHost    = map[string]int{} // host and class -> in flight
				perClass   = map[int]int{}
				finished   = map[string]int{}
				violations []string
			)
			fed := feed(s, targets...)

			var wg sync.WaitGroup
			for class, cc := range config.Classes {
				for range cc.Workers {
					wg.Add(1)
					go func() {
						defer wg.Done()
						for {
							item, ok := s.Next(class)
							if !ok {
								return
							}
							hostClass := fmt.Sprintf("%s/%d", hostOf[item.Target], class)

							mu.Lock()
							seen[label(item)]++
							perHost[hostClass]++
							perClass[class]++
							if perHost[hostClass] > config.Classes[class].HostCap {
								violations = append(violations, fmt.Sprintf("%s over its host cap", hostClass))
							}
							if perClass[class] > config.Classes[class].Workers {
								violations = append(violations, fmt.Sprintf("class %d over its workers", class))
							}
							if n := s.Targets(); n > maxTargets {
								violations = append(violations, fmt.Sprintf("%d targets admitted, over %d", n, maxTargets))
							}
							mu.Unlock()

							if rng := rand.IntN(3); rng > 0 {
								time.Sleep(time.Duration(rng) * 50 * time.Microsecond)
							}

							mu.Lock()
							perHost[hostClass]--
							perClass[class]--
							mu.Unlock()
							if targetDone, _ := s.Done(item); targetDone {
								mu.Lock()
								finished[item.Target]++
								mu.Unlock()
							}
						}
					}()
				}
			}

			waited := make(chan struct{})
			go func() { wg.Wait(); <-fed; close(waited) }()
			select {
			case <-waited:
			case <-time.After(10 * time.Second):
				t.Fatal("scan did not finish")
			}

			assert.Empty(t, violations)
			for _, target := range targets {
				for class, cc := range config.Classes {
					for template := range cc.Templates {
						key := fmt.Sprintf("%s:%d:%d", target.value, class, template)
						assert.Equal(t, 1, seen[key], "runs of %s", key)
					}
				}
				assert.Equal(t, 1, finished[target.value], "Done reporting %s finished", target.value)
			}
			assert.Zero(t, s.Targets(), "targets left in the window")
		})
	}
}

// A host that holds its items keeps only its cap of workers. The other
// targets run all their templates in the meantime.
func TestSlowHostOnlySlowsItself(t *testing.T) {
	s := newScheduler(t, Config{Classes: []ClassConfig{{Templates: 5, Workers: 4, HostCap: 2}}})
	targets := append([]offer{{value: "slow", host: "slow"}}, distinct(6)...)
	fed := feed(s, targets...)

	release := make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	var fastDone atomic.Int32
	var wg sync.WaitGroup
	// on failure, free the held workers so they and the feeder can end
	t.Cleanup(func() {
		s.Stop()
		releaseOnce()
		wg.Wait()
		<-fed
	})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				item, ok := s.Next(0)
				if !ok {
					return
				}
				if item.Target == "slow" {
					<-release
				}
				if done, _ := s.Done(item); done && item.Target != "slow" {
					fastDone.Add(1)
				}
			}
		}()
	}

	require.Eventually(t, func() bool { return fastDone.Load() == 6 }, 5*time.Second, time.Millisecond,
		"the fast targets finished while the slow host held its items")
	releaseOnce()
	wg.Wait()
	<-fed
}

// A target is admitted only when a worker has nothing it may start, so while
// the first target can use every worker, no other one is read.
func TestAdmitsOnlyWhenNothingIsReady(t *testing.T) {
	s := newScheduler(t, Config{Classes: []ClassConfig{{Templates: 3, Workers: 2, HostCap: 2}}})
	fed := feed(s, distinct(3)...)

	a, _ := next(t, s, 0)
	b, _ := next(t, s, 0)
	assert.Equal(t, []string{"t0:0:0", "t0:0:1"}, []string{label(a), label(b)})
	assert.Equal(t, 1, s.Targets(), "targets admitted")

	// t0's last template waits for a free slot on its host, so a third
	// worker brings in the next target
	c, _ := next(t, s, 0)
	assert.Equal(t, "t1:0:0", label(c))
	assert.Equal(t, 2, s.Targets(), "targets admitted")

	s.Stop()
	<-fed
}

// The least advanced target starts its next template first, so targets that
// fit in the window run breadth first.
func TestLeastAdvancedFirst(t *testing.T) {
	s := newScheduler(t, Config{Classes: []ClassConfig{{Templates: 3, Workers: 3, HostCap: 1}}})
	fed := feed(s, distinct(3)...)

	var got []string
	var items []Item[string]
	for range 3 {
		item, _ := next(t, s, 0)
		got = append(got, label(item))
		items = append(items, item)
	}
	assert.Equal(t, []string{"t0:0:0", "t1:0:0", "t2:0:0"}, got)

	// t2 then t0 finish: both are on template 1 next, t0 was admitted first
	s.Done(items[2])
	s.Done(items[0])
	item, _ := next(t, s, 0)
	assert.Equal(t, "t0:0:1", label(item))
	item, _ = next(t, s, 0)
	assert.Equal(t, "t2:0:1", label(item))

	s.Stop()
	<-fed
}

// Targets on the same host share its cap. While the host is at its cap, a
// worker runs a target on another host.
func TestHostCapIsSharedByTargets(t *testing.T) {
	s := newScheduler(t, Config{Classes: []ClassConfig{{Templates: 2, Workers: 2, HostCap: 1}}})
	fed := feed(s, offer{"a", "h"}, offer{"b", "h"}, offer{"c", "other"})

	first, _ := next(t, s, 0)
	assert.Equal(t, "a:0:0", label(first))
	second, _ := next(t, s, 0)
	assert.Equal(t, "c:0:0", label(second), "b waits for h's slot, so c runs")
	assert.Equal(t, 3, s.Targets(), "targets admitted")

	s.Done(first)
	item, _ := next(t, s, 0)
	assert.Equal(t, "b:0:0", label(item), "the least advanced target of the host goes first")

	s.Stop()
	<-fed
}

// A host with many targets in a row, as in a crawled list grouped by host,
// doesn't fill the window: targets beyond its cap aren't counted, so the
// targets after them still get in and the idle workers run them.
func TestManyTargetsOnOneHostDoNotStallOthers(t *testing.T) {
	s := newScheduler(t, Config{Classes: []ClassConfig{{Templates: 1, Workers: 2, HostCap: 1}}})
	targets := make([]offer, 0, 6)
	for i := range 5 {
		targets = append(targets, offer{value: fmt.Sprintf("a%d", i), host: "a"})
	}
	fed := feed(s, append(targets, offer{"b", "b"})...)

	first, _ := next(t, s, 0)
	assert.Equal(t, "a0:0:0", label(first))
	second, _ := next(t, s, 0)
	assert.Equal(t, "b:0:0", label(second), "b runs while host a is at its cap")
	assert.Equal(t, 6, s.Targets(), "targets admitted")

	s.Stop()
	<-fed
}

// MaxTargets bounds the targets held, counting every target of a host.
func TestMaxTargetsBoundsTheWindow(t *testing.T) {
	s := newScheduler(t, Config{Classes: []ClassConfig{{Templates: 1, Workers: 2, HostCap: 1}}, MaxTargets: 3})
	fed := feed(s, offer{"a0", "a"}, offer{"a1", "a"}, offer{"a2", "a"}, offer{"b", "b"})

	first, _ := next(t, s, 0)
	assert.Equal(t, "a0:0:0", label(first))

	ch := make(chan Item[string], 1)
	go func() {
		item, _ := s.Next(0)
		ch <- item
	}()
	// the idle worker brings in targets until the limit of 3 holds
	require.Eventually(t, func() bool { return s.Targets() == 3 }, 5*time.Second, time.Millisecond, "targets admitted")
	select {
	case item := <-ch:
		t.Fatalf("%s started with %d targets held", label(item), s.Targets())
	case <-time.After(50 * time.Millisecond):
	}
	assert.Equal(t, 3, s.Targets(), "targets admitted")

	s.Done(first)
	select {
	case item := <-ch:
		assert.Equal(t, "a1:0:0", label(item))
	case <-time.After(time.Second):
		t.Fatal("no item started after a target finished")
	}

	s.Stop()
	<-fed
}

// A class waiting on its own limit does not hold up another class.
func TestClassesAreIndependent(t *testing.T) {
	s := newScheduler(t, Config{Classes: []ClassConfig{
		{Templates: 3, Workers: 1, HostCap: 1},
		{Templates: 2, Workers: 1, HostCap: 1},
	}})
	fed := feed(s, offer{"a", "h"})

	first, _ := next(t, s, 0)
	assert.Equal(t, "a:0:0", label(first))
	held, _ := next(t, s, 1)
	assert.Equal(t, "a:1:0", label(held))

	assert.False(t, finished(s.Done(first)))
	for template := 1; template < 3; template++ {
		item, ok := next(t, s, 0)
		require.True(t, ok)
		assert.Equal(t, fmt.Sprintf("a:0:%d", template), label(item))
		assert.False(t, finished(s.Done(item)), "a still has a class 1 item in flight")
	}
	_, ok := next(t, s, 0)
	assert.False(t, ok, "class 0 has nothing left once the input is closed")

	assert.False(t, finished(s.Done(held)))
	last, _ := next(t, s, 1)
	assert.Equal(t, "a:1:1", label(last))
	assert.True(t, finished(s.Done(last)), "the last item of the target finishes it")
	<-fed
}

// Only the first class with work admits targets. A class that is quickly done
// with each target waits for the targets the first one brings in, rather than
// pulling the window ahead.
func TestOnlyTheDrivingClassAdmits(t *testing.T) {
	s := newScheduler(t, Config{Classes: []ClassConfig{
		{Templates: 3, Workers: 1, HostCap: 1},
		{Templates: 1, Workers: 1, HostCap: 1},
	}})
	fed := feed(s, distinct(3)...)

	waiting := make(chan Item[string], 1)
	go func() {
		item, _ := s.Next(1)
		waiting <- item
	}()
	time.Sleep(20 * time.Millisecond)
	assert.Zero(t, s.Targets(), "targets admitted for an idle class 1 worker")

	first, _ := next(t, s, 0)
	assert.Equal(t, "t0:0:0", label(first))
	select {
	case item := <-waiting:
		assert.Equal(t, "t0:1:0", label(item), "class 1 runs on the target class 0 admitted")
		s.Done(item)
	case <-time.After(time.Second):
		t.Fatal("class 1 did not run on the admitted target")
	}

	// class 1 is done with t0 and idle again, but only class 0 brings in t1
	go func() {
		item, _ := s.Next(1)
		waiting <- item
	}()
	time.Sleep(20 * time.Millisecond)
	assert.Equal(t, 1, s.Targets(), "targets admitted while class 0 is busy on t0")

	s.Stop()
	<-fed
}

// Stop releases a worker waiting for an item and an input waiting to offer.
func TestStopReleasesWaiters(t *testing.T) {
	s := newScheduler(t, Config{Classes: []ClassConfig{{Templates: 1, Workers: 1, HostCap: 1}}, MaxWindow: 1})
	fed := feed(s, distinct(3)...)

	item, _ := next(t, s, 0)
	// the window is full, so the input waits; a second worker would too
	waiting := make(chan bool, 1)
	go func() {
		_, ok := s.Next(0)
		waiting <- ok
	}()

	s.Stop()
	select {
	case ok := <-waiting:
		assert.False(t, ok)
	case <-time.After(time.Second):
		t.Fatal("Next stayed blocked after Stop")
	}
	select {
	case <-fed:
	case <-time.After(time.Second):
		t.Fatal("Offer stayed blocked after Stop")
	}
	assert.True(t, finished(s.Done(item)), "an item handed out before Stop still finishes its target")
}

// With no targets, workers return once the input is closed.
func TestEmptyInput(t *testing.T) {
	s := newScheduler(t, Config{Classes: []ClassConfig{{Templates: 3, Workers: 2, HostCap: 1}}})
	fed := feed(s)
	_, ok := next(t, s, 0)
	assert.False(t, ok)
	<-fed
}

// fakeGate reports limits and pauses set by the test.
type fakeGate struct {
	mu     sync.Mutex
	limits map[string]int
	paused map[string]bool
}

func newFakeGate() *fakeGate {
	return &fakeGate{limits: map[string]int{}, paused: map[string]bool{}}
}

func (g *fakeGate) Limit(key string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.limits[key]
}

func (g *fakeGate) PausedUntil(key string) time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.paused[key] {
		return time.Now().Add(time.Hour)
	}
	return time.Time{}
}

func (g *fakeGate) set(key string, limit int, paused bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.limits[key] = limit
	g.paused[key] = paused
}

// A paused host starts nothing; Refresh after the pause ends brings it back.
func TestGatePausesAHost(t *testing.T) {
	gate := newFakeGate()
	gate.set("a", 0, true)
	s := newScheduler(t, Config{Classes: []ClassConfig{{Templates: 2, Workers: 2, HostCap: 2, Gate: gate}}})
	fed := feed(s, offer{"a", "a"}, offer{"b", "b"})

	item, _ := next(t, s, 0)
	assert.Equal(t, "b:0:0", label(item), "the paused host is passed over")

	gate.set("a", 0, false)
	s.Refresh("a")
	item, _ = next(t, s, 0)
	assert.Equal(t, "a:0:0", label(item), "the host gets work once its pause ends")

	s.Stop()
	<-fed
}

// The gate's limit lowers the host's cap, and raising it lets more start.
func TestGateLimitLowersTheCap(t *testing.T) {
	gate := newFakeGate()
	gate.set("a", 1, false)
	s := newScheduler(t, Config{Classes: []ClassConfig{{Templates: 3, Workers: 2, HostCap: 3, Gate: gate}}, MaxWindow: 1})
	fed := feed(s, offer{"a", "a"})

	first, _ := next(t, s, 0)
	assert.Equal(t, "a:0:0", label(first))
	ch := make(chan Item[string], 1)
	go func() {
		item, _ := s.Next(0)
		ch <- item
	}()
	select {
	case item := <-ch:
		t.Fatalf("%s started past the gate's limit", label(item))
	case <-time.After(50 * time.Millisecond):
	}

	gate.set("a", 2, false)
	s.Refresh("a")
	select {
	case item := <-ch:
		assert.Equal(t, "a:0:1", label(item))
	case <-time.After(time.Second):
		t.Fatal("raising the limit started nothing")
	}

	s.Stop()
	<-fed
}

// Done reports the end of a host once its last target finishes.
func TestDoneReportsTheHost(t *testing.T) {
	s := newScheduler(t, Config{Classes: []ClassConfig{{Templates: 1, Workers: 2, HostCap: 2}}})
	fed := feed(s, offer{"a1", "a"}, offer{"a2", "a"})

	one, _ := next(t, s, 0)
	two, _ := next(t, s, 0)
	targetDone, hostDone := s.Done(one)
	assert.True(t, targetDone)
	assert.False(t, hostDone, "the host still has a target")
	targetDone, hostDone = s.Done(two)
	assert.True(t, targetDone)
	assert.True(t, hostDone)
	<-fed
}

// With limits and pauses changing at random while the scan runs, every item
// still runs exactly once and the scan ends.
func TestGateChangesDoNotLoseItems(t *testing.T) {
	for run := range 20 {
		rng := rand.New(rand.NewPCG(uint64(run), 11))
		gate := newFakeGate()
		hosts := 1 + rng.IntN(5)
		for h := range hosts {
			gate.set(fmt.Sprintf("h%d", h), 1+rng.IntN(3), rng.IntN(3) == 0)
		}
		s := newScheduler(t, Config{Classes: []ClassConfig{{Templates: 1 + rng.IntN(6), Workers: 1 + rng.IntN(6), HostCap: 1 + rng.IntN(4), Gate: gate}}})
		targets := make([]offer, 1+rng.IntN(15))
		for i := range targets {
			targets[i] = offer{value: fmt.Sprintf("t%d", i), host: fmt.Sprintf("h%d", rng.IntN(hosts))}
		}
		fed := feed(s, targets...)

		stop := make(chan struct{})
		changer := make(chan struct{})
		go func() {
			defer close(changer)
			r := rand.New(rand.NewPCG(uint64(run), 13))
			for {
				select {
				case <-stop:
					// unpause everything so the scan can end
					for h := range hosts {
						key := fmt.Sprintf("h%d", h)
						gate.set(key, 1+r.IntN(3), false)
						s.Refresh(key)
					}
					return
				case <-time.After(200 * time.Microsecond):
				}
				key := fmt.Sprintf("h%d", r.IntN(hosts))
				gate.set(key, 1+r.IntN(3), r.IntN(4) == 0)
				s.Refresh(key)
			}
		}()

		var mu sync.Mutex
		seen := map[string]int{}
		var wg sync.WaitGroup
		for range s.classes[0].config.Workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					item, ok := s.Next(0)
					if !ok {
						return
					}
					mu.Lock()
					seen[label(item)]++
					mu.Unlock()
					time.Sleep(50 * time.Microsecond)
					s.Done(item)
				}
			}()
		}
		time.Sleep(5 * time.Millisecond)
		close(stop)
		<-changer

		waited := make(chan struct{})
		go func() { wg.Wait(); <-fed; close(waited) }()
		select {
		case <-waited:
		case <-time.After(10 * time.Second):
			t.Fatalf("run %d did not finish", run)
		}
		for _, target := range targets {
			for template := range s.classes[0].config.Templates {
				assert.Equal(t, 1, seen[fmt.Sprintf("%s:0:%d", target.value, template)], "run %d", run)
			}
		}
	}
}

// The window counts a host by what its gate lets it run, so targets of a host
// held to 2 don't fill a window sized for 4 and keep other hosts out. A
// paused host counts for nothing.
func TestWindowCountsAHostByItsGate(t *testing.T) {
	gate := newFakeGate()
	gate.set("a", 2, false)
	s := newScheduler(t, Config{Classes: []ClassConfig{{Templates: 1, Workers: 4, HostCap: 4, Gate: gate}}})
	fed := feed(s, offer{"a1", "a"}, offer{"a2", "a"}, offer{"a3", "a"}, offer{"a4", "a"}, offer{"b", "b"})

	var got []string
	for range 3 {
		item, _ := next(t, s, 0)
		got = append(got, label(item))
	}
	assert.Equal(t, []string{"a1:0:0", "a2:0:0", "b:0:0"}, got, "b runs while a is at its gate's limit")

	gate.set("b", 4, true)
	s.Refresh("b")
	s.mu.Lock()
	assert.Zero(t, s.hosts["b"].counted, "a paused host counts for nothing")
	s.mu.Unlock()

	s.Stop()
	<-fed
}
