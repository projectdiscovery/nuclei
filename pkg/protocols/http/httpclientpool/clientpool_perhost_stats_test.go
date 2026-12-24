package httpclientpool

import (
	"runtime"
	"strconv"
	"sync"
	"testing"
)

func TestPerHostConnectionStatsStayBounded(t *testing.T) {
	ResetConnectionStats()
	t.Cleanup(ResetConnectionStats)

	const hosts = maxPerHostStatBuckets * 3
	for i := 0; i < hosts; i++ {
		recordHostConn("host-"+strconv.Itoa(i)+".example.com", i%2 == 0)
	}

	retained := len(GetPerHostConnectionStats())
	if retained != maxPerHostStatBuckets {
		t.Fatalf("per-host breakdown retained %d buckets for %d hosts (cap %d)", retained, hosts, maxPerHostStatBuckets)
	}
	if folded := GetFoldedHostConnCount(); folded != int64(hosts-retained) {
		t.Fatalf("folded = %d, want %d", folded, hosts-retained)
	}
}

// TestPerHostConnectionStatsCapIsExactUnderConcurrency pins that the cap holds
// when two goroutines admit a new host at the same moment: the check and the
// store happen together, so the map cannot end up above the cap. The run fills
// the map to one slot below the cap, then has two goroutines race for that slot,
// which is the interleaving the sequential test cannot reach.
func TestPerHostConnectionStatsCapIsExactUnderConcurrency(t *testing.T) {
	previous := runtime.GOMAXPROCS(4)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })

	const rounds = 200
	for round := 0; round < rounds; round++ {
		ResetConnectionStats()
		for i := 0; i < maxPerHostStatBuckets-1; i++ {
			recordHostConn("fill-"+strconv.Itoa(round)+"-"+strconv.Itoa(i)+".example.com", false)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		for _, name := range []string{"a", "b"} {
			go func(name string) {
				defer wg.Done()
				<-start
				recordHostConn("race-"+name+"-"+strconv.Itoa(round)+".example.com", false)
			}(name)
		}
		close(start)
		wg.Wait()

		retained := len(GetPerHostConnectionStats())
		if retained != maxPerHostStatBuckets {
			t.Fatalf("round %d: retained %d buckets, cap is %d", round, retained, maxPerHostStatBuckets)
		}
		// Every recorded host is either bucketed or folded.
		const events = maxPerHostStatBuckets - 1 + 2
		if folded := GetFoldedHostConnCount(); folded != int64(events-retained) {
			t.Fatalf("round %d: folded = %d, want %d (retained %d)", round, folded, events-retained, retained)
		}
	}
}

// BenchmarkPerHostConnectionStatsRetainedBytes reports the heap a scan keeps
// alive for the per-host breakdown after touching n distinct hosts.
func BenchmarkPerHostConnectionStatsRetainedBytes(b *testing.B) {
	for _, hosts := range []int{1000, 100000} {
		b.Run(strconv.Itoa(hosts)+"hosts", func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				ResetConnectionStats()
				runtime.GC()
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				for h := 0; h < hosts; h++ {
					recordHostConn("bench-"+strconv.Itoa(h)+".example.com", h%2 == 0)
				}
				runtime.GC()
				runtime.ReadMemStats(&after)
				b.ReportMetric(float64(after.HeapAlloc-before.HeapAlloc)/float64(hosts), "retained-B/host")
			}
			ResetConnectionStats()
		})
	}
}
