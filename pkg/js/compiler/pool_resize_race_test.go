package compiler

import (
	"context"
	"sync"
	"testing"
)

func TestPoolResizeIsRaceFree(t *testing.T) {
	lazySgInit()
	orig := GetPoolingJsVmConcurrency()
	defer SetPoolingJsVmConcurrency(orig)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				sgResizeCheck(context.Background())
			}
		}()
	}
	for j := 0; j < 200; j++ {
		SetPoolingJsVmConcurrency(50 + j%7)
	}
	wg.Wait()
}

func TestPoolResizeFollowsSetting(t *testing.T) {
	lazySgInit()
	orig := GetPoolingJsVmConcurrency()
	defer func() {
		SetPoolingJsVmConcurrency(orig)
		sgResizeCheck(context.Background())
	}()
	SetPoolingJsVmConcurrency(orig + 3)
	sgResizeCheck(context.Background())
	if got := int(pooljscSize.Load()); got != orig+3 {
		t.Fatalf("pool size = %d, want %d", got, orig+3)
	}
}
