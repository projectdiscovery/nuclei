package protocolstate

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/docker/go-units"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/utils/env"
	httputil "github.com/projectdiscovery/utils/http"
	"github.com/projectdiscovery/utils/memguardian"
)

var (
	MaxThreadsOnLowMemory          = env.GetEnvOrDefault("MEMGUARDIAN_THREADS", 0)
	MaxBytesBufferAllocOnLowMemory = env.GetEnvOrDefault("MEMGUARDIAN_ALLOC", 0)
	memTimer                       *time.Ticker
	cancelFunc                     context.CancelFunc
	memWatcherDone                 chan struct{}
	muGlobalChange                 sync.Mutex
)

func StartActiveMemGuardian(ctx context.Context) {
	muGlobalChange.Lock()
	defer muGlobalChange.Unlock()
	if memguardian.DefaultMemGuardian == nil || memTimer != nil {
		return
	}
	if err := refreshMemoryWarning(); err != nil {
		gologger.Warning().Msgf("could not check memory pressure: %s", err)
	}

	memTimer = time.NewTicker(memguardian.DefaultInterval)
	ctx, cancelFunc = context.WithCancel(ctx)
	memWatcherDone = make(chan struct{})

	ticker := memTimer
	done := memWatcherDone
	go func(t *time.Ticker) {
		defer close(done)
		if t == nil {
			return
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := refreshMemoryWarning(); err != nil {
					gologger.Warning().Msgf("could not check memory pressure: %s", err)
				}
				if IsLowOnMemory() {
					_ = GlobalGuardBytesBufferAlloc()
				} else {
					GlobalRestoreBytesBufferAlloc()
				}
			}
		}
	}(ticker)
}

func refreshMemoryWarning() error {
	usedRatio, usedBytes, err := memguardian.UsedRam()
	if err != nil {
		return err
	}

	warning := usedRatio >= memguardian.DefaultMaxUsedRamRatio
	if maxRam := env.GetEnvOrDefault(memguardian.MemGuardianMaxUsedMemoryENV, ""); maxRam != "" {
		maxBytes, err := units.FromHumanSize(maxRam)
		if err != nil {
			return err
		}
		warning = warning || maxBytes > 0 && usedBytes >= uint64(maxBytes)
	}
	memguardian.DefaultMemGuardian.Warning.Store(warning)
	return nil
}

func StopActiveMemGuardian() {
	muGlobalChange.Lock()
	defer muGlobalChange.Unlock()

	if memguardian.DefaultMemGuardian == nil {
		return
	}

	if cancelFunc != nil {
		cancelFunc()
		cancelFunc = nil
	}
	if memWatcherDone != nil {
		<-memWatcherDone
		memWatcherDone = nil
	}
	if memTimer != nil {
		memTimer.Stop()
		memTimer = nil
	}
}

const (
	lowMemoryOverrideUnset int32 = iota
	lowMemoryOverrideOff
	lowMemoryOverrideOn
)

// lowMemoryOverride replaces the guardian's own signal while it is set. The
// guardian keeps refreshing that signal from the machine's memory, so a test
// that needs the pressure on or off cannot rely on the flag alone: on a loaded
// runner the real signal comes back on its own.
var lowMemoryOverride atomic.Int32

// OverrideLowMemory makes IsLowOnMemory report low while low is true and not low
// while it is false, until the returned function is called. It is for tests: the
// pressure they need must not depend on how loaded the machine is.
func OverrideLowMemory(low bool) (restore func()) {
	previous := lowMemoryOverride.Load()
	if low {
		lowMemoryOverride.Store(lowMemoryOverrideOn)
	} else {
		lowMemoryOverride.Store(lowMemoryOverrideOff)
	}
	return func() { lowMemoryOverride.Store(previous) }
}

func IsLowOnMemory() bool {
	switch lowMemoryOverride.Load() {
	case lowMemoryOverrideOn:
		return true
	case lowMemoryOverrideOff:
		return false
	}
	if memguardian.DefaultMemGuardian != nil && memguardian.DefaultMemGuardian.Warning.Load() {
		return true
	}
	return false
}

// GuardThreads on caller
func GuardThreadsOrDefault(current int) int {
	if MaxThreadsOnLowMemory > 0 {
		return min(current, MaxThreadsOnLowMemory)
	}

	fraction := int(current / 5)
	if fraction > 0 {
		return fraction
	}

	return 1
}

// Global setting
func GlobalGuardBytesBufferAlloc() error {
	if !muGlobalChange.TryLock() {
		return nil
	}
	defer muGlobalChange.Unlock()

	// if current capacity was not reduced decrease it
	if MaxBytesBufferAllocOnLowMemory > 0 && httputil.DefaultBufferSize == httputil.GetPoolSize() {
		gologger.Debug().Msgf("reducing bytes.buffer pool size to: %d", MaxBytesBufferAllocOnLowMemory)
		delta := httputil.GetPoolSize() - int64(MaxBytesBufferAllocOnLowMemory)
		return httputil.ChangePoolSize(-delta)
	}

	return nil
}

// Global setting
func GlobalRestoreBytesBufferAlloc() {
	if !muGlobalChange.TryLock() {
		return
	}
	defer muGlobalChange.Unlock()

	if httputil.DefaultBufferSize != httputil.GetPoolSize() {
		delta := httputil.DefaultBufferSize - httputil.GetPoolSize()
		gologger.Debug().Msgf("restoring bytes.buffer pool size to: %d", httputil.DefaultBufferSize)
		_ = httputil.ChangePoolSize(delta)
	}
}
