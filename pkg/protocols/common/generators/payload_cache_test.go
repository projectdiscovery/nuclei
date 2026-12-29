package generators

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
)

// resetPayloadCache installs a cache with the given budget for one test and
// puts the process cache back afterwards.
func resetPayloadCache(t *testing.T, maxBytes int64) *payloadFileCache {
	t.Helper()
	previous := payloadFiles
	cache := newPayloadFileCache(maxBytes)
	payloadFiles = cache
	t.Cleanup(func() { payloadFiles = previous })
	return cache
}

// newFilePayloadGenerator returns a generator whose payload files come from
// disk through the default helper file loader.
func newFilePayloadGenerator() *PayloadGenerator {
	opts := types.DefaultOptions()
	opts.AllowLocalFileAccess = true
	return &PayloadGenerator{options: opts, catalog: &fakeCatalog{}}
}

func writePayloadFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("could not write payload file: %s", err)
	}
	return path
}

func TestPayloadFileIsReadOnceAcrossTemplates(t *testing.T) {
	resetPayloadCache(t, defaultPayloadCacheBytes)
	dir := t.TempDir()
	path := writePayloadFile(t, dir, "words.txt", "alpha\nbeta\ngamma\n")

	first, err := newFilePayloadGenerator().loadPayloads(map[string]interface{}{"A": path}, filepath.Join(dir, "one.yaml"))
	if err != nil {
		t.Fatalf("first template: %s", err)
	}
	second, err := newFilePayloadGenerator().loadPayloads(map[string]interface{}{"A": path}, filepath.Join(dir, "two.yaml"))
	if err != nil {
		t.Fatalf("second template: %s", err)
	}

	if got := strings.Join(first["A"], ","); got != "alpha,beta,gamma" {
		t.Fatalf("unexpected payloads: %s", got)
	}
	if &first["A"][0] != &second["A"][0] {
		t.Fatal("the second template read its own copy of the payload file")
	}
	if hits, misses := payloadFiles.stats(); hits != 1 || misses != 1 {
		t.Fatalf("expected one read and one hit, got %d hits and %d misses", hits, misses)
	}
}

func TestPayloadFileCacheFollowsTheFile(t *testing.T) {
	resetPayloadCache(t, defaultPayloadCacheBytes)
	dir := t.TempDir()
	path := writePayloadFile(t, dir, "words.txt", "alpha\n")
	template := filepath.Join(dir, "one.yaml")

	if _, err := newFilePayloadGenerator().loadPayloads(map[string]interface{}{"A": path}, template); err != nil {
		t.Fatalf("first read: %s", err)
	}

	if err := os.WriteFile(path, []byte("delta\n"), 0o600); err != nil {
		t.Fatalf("could not rewrite payload file: %s", err)
	}
	later := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatalf("could not touch payload file: %s", err)
	}

	payloads, err := newFilePayloadGenerator().loadPayloads(map[string]interface{}{"A": path}, template)
	if err != nil {
		t.Fatalf("second read: %s", err)
	}
	if got := strings.Join(payloads["A"], ","); got != "delta" {
		t.Fatalf("a rewritten payload file was served from the cache: %s", got)
	}
}

func TestPayloadFileLongLineIsRead(t *testing.T) {
	resetPayloadCache(t, defaultPayloadCacheBytes)
	dir := t.TempDir()
	long := strings.Repeat("a", 200<<10)
	path := writePayloadFile(t, dir, "words.txt", long+"\nnext\n")

	payloads, err := newFilePayloadGenerator().loadPayloads(map[string]interface{}{"A": path}, filepath.Join(dir, "one.yaml"))
	if err != nil {
		t.Fatalf("a long payload line failed the read: %s", err)
	}
	if len(payloads["A"]) != 2 || len(payloads["A"][0]) != len(long) {
		t.Fatalf("unexpected payloads: %d lines", len(payloads["A"]))
	}
}

func TestPayloadFileLineOverTheLimitNamesTheFile(t *testing.T) {
	resetPayloadCache(t, defaultPayloadCacheBytes)
	dir := t.TempDir()
	path := writePayloadFile(t, dir, "words.txt", strings.Repeat("b", maxPayloadLineSize+lineTerminatorBytes+1)+"\n")

	_, err := newFilePayloadGenerator().loadPayloads(map[string]interface{}{"A": path}, filepath.Join(dir, "one.yaml"))
	if err == nil {
		t.Fatal("a payload line over the limit was accepted")
	}
	if !strings.Contains(err.Error(), "may not be longer than") {
		t.Fatalf("the error does not name the line limit: %s", err)
	}
}

func TestPayloadFileWithCustomLoaderIsNotCached(t *testing.T) {
	resetPayloadCache(t, defaultPayloadCacheBytes)
	reads := 0
	opts := types.DefaultOptions()
	opts.LoadHelperFileFunction = func(string, string, catalog.Catalog) (io.ReadCloser, error) {
		reads++
		return io.NopCloser(strings.NewReader("x\ny\n")), nil
	}
	generator := &PayloadGenerator{options: opts, catalog: &fakeCatalog{}}

	for i := 0; i < 2; i++ {
		if _, err := generator.loadPayloads(map[string]interface{}{"A": "words.txt"}, "one.yaml"); err != nil {
			t.Fatalf("read %d: %s", i, err)
		}
	}
	if reads != 2 {
		t.Fatalf("expected the custom loader to serve both reads, it served %d", reads)
	}
	if hits, misses := payloadFiles.stats(); hits != 0 || misses != 0 {
		t.Fatalf("a custom loader was cached: %d hits, %d misses", hits, misses)
	}
}

func TestPayloadFileCacheEvictsLeastRecentlyUsed(t *testing.T) {
	dir := t.TempDir()
	firstPath := writePayloadFile(t, dir, "first.txt", "aaaaa\n")
	secondPath := writePayloadFile(t, dir, "second.txt", "bbbbb\n")
	firstInfo, err := os.Stat(firstPath)
	if err != nil {
		t.Fatal(err)
	}
	secondInfo, err := os.Stat(secondPath)
	if err != nil {
		t.Fatal(err)
	}

	// a one line entry costs its text plus the string header that holds it
	entryBytes := int64(len("aaaaa")) + lineHeaderBytes
	cache := newPayloadFileCache(entryBytes + entryBytes/2)
	cache.put(firstPath, firstInfo, []string{"aaaaa"})
	if _, ok := cache.get(firstPath, firstInfo); !ok {
		t.Fatal("the first entry was not stored")
	}
	cache.put(secondPath, secondInfo, []string{"bbbbb"})

	if cache.count() != 1 || cache.size() != entryBytes {
		t.Fatalf("expected one entry of %d bytes, got %d entries of %d bytes", entryBytes, cache.count(), cache.size())
	}
	if _, ok := cache.get(firstPath, firstInfo); ok {
		t.Fatal("the least recently used entry survived eviction")
	}
	if _, ok := cache.get(secondPath, secondInfo); !ok {
		t.Fatal("the newest entry was evicted")
	}
}

// TestPayloadFileCacheChargesTheLineHeaders checks that the budget covers what
// the lines cost beyond their text, which is what makes a file of many short
// lines expensive.
func TestPayloadFileCacheChargesTheLineHeaders(t *testing.T) {
	dir := t.TempDir()
	path := writePayloadFile(t, dir, "short.txt", "a\nb\nc\n")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	cache := newPayloadFileCache(3)
	cache.put(path, info, []string{"a", "b", "c"})
	if cache.count() != 0 {
		t.Fatalf("three one-byte lines were cached in a 3 byte budget")
	}
}

// TestPayloadFileLineAtTheLimitIsRead checks that a line of exactly the
// declared limit still reads, which needs room for its terminator.
func TestPayloadFileLineAtTheLimitIsRead(t *testing.T) {
	resetPayloadCache(t, defaultPayloadCacheBytes)
	dir := t.TempDir()
	path := writePayloadFile(t, dir, "words.txt", strings.Repeat("c", maxPayloadLineSize)+"\n")

	payloads, err := newFilePayloadGenerator().loadPayloads(map[string]interface{}{"A": path}, filepath.Join(dir, "one.yaml"))
	if err != nil {
		t.Fatalf("a line of exactly the limit failed the read: %s", err)
	}
	if len(payloads["A"]) != 1 || len(payloads["A"][0]) != maxPayloadLineSize {
		t.Fatalf("unexpected payloads: %d lines", len(payloads["A"]))
	}
}

func TestPayloadFileCacheSkipsAFileBiggerThanItsBudget(t *testing.T) {
	dir := t.TempDir()
	path := writePayloadFile(t, dir, "big.txt", "0123456789\n")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	cache := newPayloadFileCache(4)
	cache.put(path, info, []string{"0123456789"})
	if cache.count() != 0 || cache.size() != 0 {
		t.Fatalf("a file bigger than the budget was cached: %d entries", cache.count())
	}
}

func TestPayloadFileCacheConcurrentUse(t *testing.T) {
	dir := t.TempDir()
	path := writePayloadFile(t, dir, "words.txt", "one\ntwo\n")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	cache := newPayloadFileCache(1 << 20)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				cache.put(path, info, []string{"one", "two"})
				cache.get(path, info)
				cache.size()
			}
		}()
	}
	wg.Wait()

	if cache.count() != 1 || cache.size() != 2*lineHeaderBytes+6 {
		t.Fatalf("unexpected cache state: %d entries, %d bytes", cache.count(), cache.size())
	}
}

func benchmarkPayloadFileRead(b *testing.B, cacheBytes int64) {
	dir := b.TempDir()
	path := filepath.Join(dir, "words.txt")
	var builder strings.Builder
	for i := 0; i < 20000; i++ {
		builder.WriteString("payload-value-")
		builder.WriteString(strings.Repeat("x", 20))
		builder.WriteString("\n")
	}
	if err := os.WriteFile(path, []byte(builder.String()), 0o600); err != nil {
		b.Fatalf("could not write payload file: %s", err)
	}

	previous := payloadFiles
	payloadFiles = newPayloadFileCache(cacheBytes)
	defer func() { payloadFiles = previous }()

	generator := newFilePayloadGenerator()
	if _, err := generator.loadPayloadsFromFile(path, filepath.Join(dir, "one.yaml")); err != nil {
		b.Fatalf("could not warm the read: %s", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := generator.loadPayloadsFromFile(path, filepath.Join(dir, "one.yaml")); err != nil {
			b.Fatalf("read failed: %s", err)
		}
	}
}

// BenchmarkPayloadFileShared measures a template naming a payload file that
// another template already read.
func BenchmarkPayloadFileShared(b *testing.B) {
	benchmarkPayloadFileRead(b, defaultPayloadCacheBytes)
}

// BenchmarkPayloadFileUnshared measures the same read with caching turned off.
func BenchmarkPayloadFileUnshared(b *testing.B) {
	benchmarkPayloadFileRead(b, 0)
}

// TestConcurrentColdLoadsShareOneRead checks that templates that name the same
// payload file at the same time read it once and share the lines.
func TestConcurrentColdLoadsShareOneRead(t *testing.T) {
	cache := resetPayloadCache(t, defaultPayloadCacheBytes)
	dir := t.TempDir()
	path := writePayloadFile(t, dir, "words.txt", strings.Repeat("payload-line\n", 500))

	const callers = 8
	results := make([][]string, callers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			payloads, err := newFilePayloadGenerator().loadPayloads(map[string]interface{}{"A": path}, filepath.Join(dir, "template.yaml"))
			if err != nil {
				t.Errorf("caller %d: %s", i, err)
				return
			}
			results[i] = payloads["A"]
		}(i)
	}
	close(start)
	wg.Wait()

	// every caller misses the cache before the first one stores the file, so
	// the number of reads is what says the work was shared
	if reads := cache.fileReads(); reads != 1 {
		t.Fatalf("expected one read of the file, got %d", reads)
	}
	for i := 1; i < callers; i++ {
		if len(results[i]) != len(results[0]) {
			t.Fatalf("caller %d got %d lines, caller 0 got %d", i, len(results[i]), len(results[0]))
		}
		if &results[0][0] != &results[i][0] {
			t.Fatalf("caller %d kept its own copy of the payloads", i)
		}
	}
}

// TestPayloadFileCacheChargesTheSliceCapacity checks that a grown slice is
// charged for what it retains, not for the lines it currently holds.
func TestPayloadFileCacheChargesTheSliceCapacity(t *testing.T) {
	dir := t.TempDir()
	path := writePayloadFile(t, dir, "words.txt", "a\n")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	lines := make([]string, 1, 8)
	lines[0] = "a"
	cache := newPayloadFileCache(lineHeaderBytes + 2)
	cache.put(path, info, lines)
	if cache.count() != 0 {
		t.Fatalf("a slice with room for 8 lines was cached in a budget for one")
	}
}

// TestReadOnceKeepsFileVersionsApart checks that a caller that sees a newer
// version of a file does not join the read of the older one.
func TestReadOnceKeepsFileVersionsApart(t *testing.T) {
	dir := t.TempDir()
	path := writePayloadFile(t, dir, "words.txt", "one\n")
	older, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}
	newer, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	cache := newPayloadFileCache(1 << 20)
	started := make(chan struct{})
	release := make(chan struct{})
	leader := make(chan []string, 1)
	go func() {
		lines, _ := cache.readOnce(path, older, func() ([]string, error) {
			close(started)
			<-release
			cache.noteFileRead()
			return []string{"old"}, nil
		})
		leader <- lines
	}()
	<-started

	lines, err := cache.readOnce(path, newer, func() ([]string, error) {
		cache.noteFileRead()
		return []string{"new"}, nil
	})
	if err != nil {
		t.Fatalf("the newer read failed: %s", err)
	}
	if len(lines) != 1 || lines[0] != "new" {
		t.Fatalf("a caller was served the older version: %#v", lines)
	}

	close(release)
	if got := <-leader; len(got) != 1 || got[0] != "old" {
		t.Fatalf("unexpected result for the older version: %#v", got)
	}
	if reads := cache.fileReads(); reads != 2 {
		t.Fatalf("expected two reads of two versions, got %d", reads)
	}
}

// TestReadOnceWaitsForTheLeader checks the wait itself: a caller that arrives
// while a read is in flight waits for it instead of reading the file again.
func TestReadOnceWaitsForTheLeader(t *testing.T) {
	dir := t.TempDir()
	path := writePayloadFile(t, dir, "words.txt", "one\ntwo\n")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	cache := newPayloadFileCache(1 << 20)
	release := make(chan struct{})
	started := make(chan struct{})
	leader := make(chan []string, 1)
	go func() {
		lines, _ := cache.readOnce(path, info, func() ([]string, error) {
			close(started)
			<-release
			cache.noteFileRead()
			return []string{"one", "two"}, nil
		})
		leader <- lines
	}()
	<-started

	follower := make(chan []string, 1)
	go func() {
		lines, _ := cache.readOnce(path, info, func() ([]string, error) {
			cache.noteFileRead()
			return []string{"other"}, nil
		})
		follower <- lines
	}()

	deadline := time.Now().Add(5 * time.Second)
	for cache.waiting() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if cache.waiting() == 0 {
		t.Fatal("the second caller did not wait for the read in flight")
	}
	close(release)

	leaderLines := <-leader
	followerLines := <-follower
	if len(leaderLines) != 2 || &leaderLines[0] != &followerLines[0] {
		t.Fatalf("the callers did not share one read: %#v and %#v", leaderLines, followerLines)
	}
	if reads := cache.fileReads(); reads != 1 {
		t.Fatalf("expected one read of the file, got %d", reads)
	}
}

func TestClearPayloadFileCacheDropsEveryFile(t *testing.T) {
	cache := resetPayloadCache(t, 1<<20)
	dir := t.TempDir()
	path := writePayloadFile(t, dir, "words.txt", "one\ntwo\n")
	templatePath := filepath.Join(dir, "template.yaml")

	generator := newFilePayloadGenerator()
	if _, err := generator.loadPayloadsFromFile(path, templatePath); err != nil {
		t.Fatalf("could not load payloads: %s", err)
	}
	if cache.count() != 1 || cache.size() == 0 {
		t.Fatalf("expected the file to be cached, got %d files and %d bytes", cache.count(), cache.size())
	}

	ClearPayloadFileCache()
	if cache.count() != 0 || cache.size() != 0 {
		t.Fatalf("expected an empty cache, got %d files and %d bytes", cache.count(), cache.size())
	}
	if _, err := generator.loadPayloadsFromFile(path, templatePath); err != nil {
		t.Fatalf("could not load payloads after a clear: %s", err)
	}
	if cache.count() != 1 {
		t.Fatalf("expected the file to be cached again, got %d files", cache.count())
	}
}

type failingPayloadReader struct{}

func (failingPayloadReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (failingPayloadReader) Close() error             { return nil }

func TestPayloadReadErrorIsNotReportedAsALongLine(t *testing.T) {
	_, err := readPayloadLines(failingPayloadReader{})
	if err == nil {
		t.Fatal("expected the read error")
	}
	if strings.Contains(err.Error(), "may not be longer than") {
		t.Fatalf("a read error was reported as an over-long line: %s", err)
	}
	if !strings.Contains(err.Error(), io.ErrUnexpectedEOF.Error()) {
		t.Fatalf("the read error was lost: %s", err)
	}
}
