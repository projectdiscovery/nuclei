package index

import (
	"encoding/gob"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/adrg/xdg"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/stringslice"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/code"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/headless"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/stretchr/testify/require"
)

func TestNewIndex(t *testing.T) {
	t.Run("with custom directory", func(t *testing.T) {
		tmpDir := t.TempDir()
		cache, err := NewIndex(tmpDir)
		require.NoError(t, err, "Failed to create cache with custom directory")
		require.NotNil(t, cache, "Cache should not be nil")
		require.Equal(t, filepath.Join(tmpDir, IndexFileName), cache.cacheFile)
		require.Equal(t, IndexVersion, cache.version)
	})

	t.Run("with default directory", func(t *testing.T) {
		oldConfig := config.DefaultConfig
		oldCacheHome := xdg.CacheHome
		cacheHome := t.TempDir()
		xdg.CacheHome = cacheHome
		config.DefaultConfig = &config.Config{}
		t.Cleanup(func() {
			config.DefaultConfig = oldConfig
			xdg.CacheHome = oldCacheHome
		})

		cache, err := NewDefaultIndex()
		require.NoError(t, err, "Failed to create cache with default directory")
		require.NotNil(t, cache, "Cache should not be nil")
		require.Equal(t, filepath.Join(cacheHome, config.BinaryName, IndexFileName), cache.cacheFile)
	})

	t.Run("creates private directory", func(t *testing.T) {
		cacheDir := filepath.Join(t.TempDir(), "cache")
		_, err := NewIndex(cacheDir)
		require.NoError(t, err)
		info, err := os.Stat(cacheDir)
		require.NoError(t, err)
		if runtime.GOOS != "windows" {
			require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
		}
	})
}

func TestMetadataIsValidatedForRejectsUnknownMode(t *testing.T) {
	metadata := &Metadata{Validation: ValidationMode(255)}

	require.False(t, metadata.IsValidatedFor(false))
	require.False(t, metadata.IsValidatedFor(true))
}

func TestCacheBasicOperations(t *testing.T) {
	tmpDir := t.TempDir()
	cache, err := NewIndex(tmpDir)
	require.NoError(t, err)

	metadata := &Metadata{
		ID:       "concurrent-test",
		FilePath: "/tmp/concurrent.yaml",
	}

	t.Run("Set and Has", func(t *testing.T) {
		cache.Set(metadata.FilePath, metadata)
		require.Equal(t, 1, cache.Size(), "Cache size should be 1 after Set")
		require.True(t, cache.Has(metadata.FilePath), "Cache should contain the path after Set")
		require.False(t, cache.Has("/nonexistent"), "Cache should not contain nonexistent path")
	})

	t.Run("Get with validation", func(t *testing.T) {
		// Get should fail validation for nonexistent file
		retrieved, found := cache.Get(metadata.FilePath)
		require.False(t, found, "Get should fail validation for nonexistent file")
		require.Nil(t, retrieved, "Retrieved metadata should be nil for invalid entry")
	})

	t.Run("Delete", func(t *testing.T) {
		cache.Set(metadata.FilePath, metadata)
		require.True(t, cache.Has(metadata.FilePath), "Cache should contain path before Delete")

		cache.Delete(metadata.FilePath)
		require.False(t, cache.Has(metadata.FilePath), "Cache should not contain path after Delete")
	})

	t.Run("Clear", func(t *testing.T) {
		cache.Set(metadata.FilePath, metadata)
		cache.Set("/tmp/test2.yaml", &Metadata{ID: "test2", FilePath: "/tmp/test2.yaml"})
		require.True(t, cache.Size() > 0, "Cache should have entries before Clear")

		cache.Clear()
		require.Equal(t, 0, cache.Size(), "Cache should be empty after Clear")
	})
}

func TestCachePersistence(t *testing.T) {
	tmpDir := t.TempDir()

	metadata1 := &Metadata{
		ID:           "persist-test-1",
		FilePath:     "/tmp/persist1.yaml",
		Name:         "Persistence Test 1",
		Authors:      []string{"tester"},
		Tags:         []string{"test"},
		Severity:     "medium",
		ProtocolType: "dns",
	}

	metadata2 := &Metadata{
		ID:           "persist-test-2",
		FilePath:     "/tmp/persist2.yaml",
		Name:         "Persistence Test 2",
		Authors:      []string{"tester2"},
		Tags:         []string{"cve"},
		Severity:     "critical",
		ProtocolType: "http",
	}

	t.Run("Save and Load", func(t *testing.T) {
		// Create cache and add entries
		cache1, err := NewIndex(tmpDir)
		require.NoError(t, err)

		cache1.Set(metadata1.FilePath, metadata1)
		cache1.Set(metadata2.FilePath, metadata2)
		require.Equal(t, 2, cache1.Size())

		// Save to disk
		err = cache1.Save()
		require.NoError(t, err, "Failed to save cache")

		// Verify cache file exists
		cacheFile := filepath.Join(tmpDir, IndexFileName)
		stat, err := os.Stat(cacheFile)
		require.NoError(t, err, "Cache file should exist")
		require.Greater(t, stat.Size(), int64(0), "Cache file should not be empty")
		if runtime.GOOS != "windows" {
			require.Equal(t, os.FileMode(0o600), stat.Mode().Perm())
		}

		// Create new cache and load
		cache2, err := NewIndex(tmpDir)
		require.NoError(t, err)
		require.Equal(t, 0, cache2.Size(), "New cache should be empty before Load")

		err = cache2.Load()
		require.NoError(t, err, "Failed to load cache")

		// Verify data was loaded
		require.Equal(t, 2, cache2.Size(), "Loaded cache should have 2 entries")
		require.True(t, cache2.Has(metadata1.FilePath), "Loaded cache should contain first entry")
		require.True(t, cache2.Has(metadata2.FilePath), "Loaded cache should contain second entry")
	})

	t.Run("Load non-existent cache", func(t *testing.T) {
		emptyDir := t.TempDir()
		cache, err := NewIndex(emptyDir)
		require.NoError(t, err)

		// Loading non-existent cache should not error
		err = cache.Load()
		require.NoError(t, err, "Loading non-existent cache should not error")
		require.Equal(t, 0, cache.Size(), "Cache should be empty after loading non-existent file")
	})

	t.Run("Atomic save", func(t *testing.T) {
		cache, err := NewIndex(tmpDir)
		require.NoError(t, err)

		cache.Set(metadata1.FilePath, metadata1)
		err = cache.Save()
		require.NoError(t, err)

		// Verify no .tmp file left behind
		tmpFiles, err := filepath.Glob(filepath.Join(tmpDir, IndexFileName+".*.tmp"))
		require.NoError(t, err)
		require.Empty(t, tmpFiles, "Temporary file should not exist after save")

		// Verify actual cache file exists
		cacheFile := filepath.Join(tmpDir, IndexFileName)
		_, err = os.Stat(cacheFile)
		require.NoError(t, err, "Cache file should exist")
	})
}

func TestCacheSaveSkipsUnchangedIndex(t *testing.T) {
	tmpDir := t.TempDir()
	cache, err := NewIndex(tmpDir)
	require.NoError(t, err)

	cache.Set("/tmp/unchanged.yaml", &Metadata{
		ID:       "unchanged",
		FilePath: "/tmp/unchanged.yaml",
	})
	require.NoError(t, cache.Save())

	cacheFile := filepath.Join(tmpDir, IndexFileName)
	oldTime := time.Unix(1, 0)
	require.NoError(t, os.Chtimes(cacheFile, oldTime, oldTime))

	require.NoError(t, cache.Save())

	stat, err := os.Stat(cacheFile)
	require.NoError(t, err)
	require.Equal(t, oldTime, stat.ModTime(), "unchanged cache should not be rewritten")
}

func TestCacheLoadRejectsModifiedIndex(t *testing.T) {
	tmpDir := t.TempDir()
	persisted, err := NewIndex(tmpDir)
	require.NoError(t, err)
	persisted.Set("/tmp/persisted.yaml", &Metadata{ID: "persisted", FilePath: "/tmp/persisted.yaml"})
	require.NoError(t, persisted.Save())

	cache, err := NewIndex(tmpDir)
	require.NoError(t, err)
	cache.Set("/tmp/unsaved.yaml", &Metadata{ID: "unsaved", FilePath: "/tmp/unsaved.yaml"})

	require.Error(t, cache.Load())
	require.True(t, cache.Has("/tmp/unsaved.yaml"), "rejected load must preserve unsaved entries")
}

func TestCacheGetSynchronouslyInvalidatesStaleEntry(t *testing.T) {
	tmpDir := t.TempDir()
	templatePath := filepath.Join(tmpDir, "stale.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte("id: stale"), 0o600))

	cache, err := NewIndex(tmpDir)
	require.NoError(t, err)
	cache.Set(templatePath, &Metadata{
		ID:       "stale",
		FilePath: templatePath,
		ModTime:  time.Unix(1, 0),
	})

	metadata, found := cache.Get(templatePath)
	require.False(t, found)
	require.Nil(t, metadata)
	require.False(t, cache.Has(templatePath), "Get must finish stale-entry invalidation before returning")
}

func TestCacheMetadataIsDefensivelyCopied(t *testing.T) {
	tmpDir := t.TempDir()
	templatePath := filepath.Join(tmpDir, "metadata.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte("id: metadata"), 0o600))
	info, err := os.Stat(templatePath)
	require.NoError(t, err)

	cache, err := NewIndex(tmpDir)
	require.NoError(t, err)
	input := &Metadata{
		ID:               "original",
		FilePath:         templatePath,
		ModTime:          info.ModTime(),
		Authors:          []string{"original-author"},
		Tags:             []string{"original-tag"},
		AffectedVersions: []string{"< 1.0"},
	}
	cache.Set(templatePath, input)

	input.ID = "mutated-input"
	input.Authors[0] = "mutated-input-author"
	input.Tags[0] = "mutated-input-tag"
	input.AffectedVersions[0] = "< 2.0"
	require.NoError(t, cache.Save())

	fromGet, found := cache.Get(templatePath)
	require.True(t, found)
	fromGet.ID = "mutated-get"
	fromGet.Authors[0] = "mutated-get-author"
	fromGet.AffectedVersions[0] = "< 3.0"

	fromGetAll := cache.GetAll()
	fromGetAll[templatePath].ID = "mutated-get-all"
	fromGetAll[templatePath].Tags[0] = "mutated-get-all-tag"
	require.NoError(t, cache.Save())

	loaded, err := NewIndex(tmpDir)
	require.NoError(t, err)
	require.NoError(t, loaded.Load())
	metadata := loaded.GetAll()[templatePath]
	require.Equal(t, "original", metadata.ID)
	require.Equal(t, []string{"original-author"}, metadata.Authors)
	require.Equal(t, []string{"original-tag"}, metadata.Tags)
	require.Equal(t, []string{"< 1.0"}, metadata.AffectedVersions)
}

func TestCacheClearPersistsEmptyIndexWithoutLoad(t *testing.T) {
	tmpDir := t.TempDir()
	persisted, err := NewIndex(tmpDir)
	require.NoError(t, err)
	persisted.Set("/tmp/persisted.yaml", &Metadata{ID: "persisted", FilePath: "/tmp/persisted.yaml"})
	require.NoError(t, persisted.Save())

	cache, err := NewIndex(tmpDir)
	require.NoError(t, err)
	cache.Clear()
	require.NoError(t, cache.Save())

	loaded, err := NewIndex(tmpDir)
	require.NoError(t, err)
	require.NoError(t, loaded.Load())
	require.Equal(t, 0, loaded.Size())
}

func TestFilterFuncCanMutateIndex(t *testing.T) {
	cache, err := NewIndex(t.TempDir())
	require.NoError(t, err)
	cache.Set("/tmp/original.yaml", &Metadata{ID: "original", FilePath: "/tmp/original.yaml"})

	done := make(chan []string, 1)
	go func() {
		done <- cache.FilterFunc(func(*Metadata) bool {
			cache.Set("/tmp/from-callback.yaml", &Metadata{ID: "callback", FilePath: "/tmp/from-callback.yaml"})
			return true
		})
	}()

	select {
	case paths := <-done:
		require.Equal(t, []string{"/tmp/original.yaml"}, paths)
	case <-time.After(time.Second):
		t.Fatal("FilterFunc deadlocked when its callback mutated the index")
	}
}

func TestIndexVersionMismatch(t *testing.T) {
	tmpDir := t.TempDir()

	// Create cache with current version
	cache1, err := NewIndex(tmpDir)
	require.NoError(t, err)

	metadata := &Metadata{
		ID:       "version-test",
		FilePath: "/tmp/version.yaml",
	}
	cache1.Set(metadata.FilePath, metadata)

	// Save with current version
	err = cache1.Save()
	require.NoError(t, err)

	// Manually modify version and save again
	cache1.mu.Lock()
	cache1.version = 999
	cache1.dirty = true
	cache1.mu.Unlock()
	err = cache1.Save()
	require.NoError(t, err)

	// Try to load with different version
	cache2, err := NewIndex(tmpDir)
	require.NoError(t, err)

	// Load should succeed but cache should be empty (version mismatch)
	err = cache2.Load()
	require.NoError(t, err, "Load should not error on version mismatch")
	require.Equal(t, 0, cache2.Size(), "Cache should be empty after version mismatch")
}

func TestCacheCorruptedFile(t *testing.T) {
	tmpDir := t.TempDir()
	cacheFile := filepath.Join(tmpDir, IndexFileName)

	// Create corrupted cache file
	err := os.WriteFile(cacheFile, []byte("corrupted data that is not valid gob"), 0644)
	require.NoError(t, err)

	// Try to load corrupted cache
	cache, err := NewIndex(tmpDir)
	require.NoError(t, err)

	err = cache.Load()
	require.NoError(t, err, "Load should not error on corrupted cache")
	require.Equal(t, 0, cache.Size(), "Cache should be empty after loading corrupted file")

	// Corrupted file should be removed
	_, err = os.Stat(cacheFile)
	require.True(t, os.IsNotExist(err), "Corrupted cache file should be removed")
}

func TestMetadataValidation(t *testing.T) {
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "test.yaml")

	t.Run("Valid metadata", func(t *testing.T) {
		// Create a test file
		err := os.WriteFile(tmpFile, []byte("id: test\ninfo:\n  name: Test"), 0644)
		require.NoError(t, err)

		info, err := os.Stat(tmpFile)
		require.NoError(t, err)

		// Create metadata with correct checksum
		metadata := &Metadata{
			ID:       "test",
			FilePath: tmpFile,
			ModTime:  info.ModTime(),
			Size:     info.Size(),
		}

		// Should be valid
		require.True(t, metadata.IsValid(), "Metadata should be valid for unchanged file")
	})

	t.Run("Invalid metadata after file modification", func(t *testing.T) {
		// Create the test file first to ensure it exists in this subtest
		err := os.WriteFile(tmpFile, []byte("id: test\ninfo:\n  name: Test"), 0644)
		require.NoError(t, err)

		// Set file ModTime to past to ensure modification is detectable
		oldTime := time.Now().Add(-2 * time.Second)
		err = os.Chtimes(tmpFile, oldTime, oldTime)
		require.NoError(t, err)

		info, err := os.Stat(tmpFile)
		require.NoError(t, err)

		metadata := &Metadata{
			ID:       "test",
			FilePath: tmpFile,
			ModTime:  info.ModTime(),
		}

		// Modify file
		err = os.WriteFile(tmpFile, []byte("id: test\ninfo:\n  name: Modified"), 0644)
		require.NoError(t, err)

		// Should now be invalid
		require.False(t, metadata.IsValid(), "Metadata should be invalid after file modification")
	})

	t.Run("Invalid metadata for deleted file", func(t *testing.T) {
		// Create the test file first to ensure it exists in this subtest
		err := os.WriteFile(tmpFile, []byte("id: test\ninfo:\n  name: Test"), 0644)
		require.NoError(t, err)

		info, err := os.Stat(tmpFile)
		require.NoError(t, err)

		metadata := &Metadata{
			ID:       "test",
			FilePath: tmpFile,
			ModTime:  info.ModTime(),
		}

		// Delete file
		err = os.Remove(tmpFile)
		require.NoError(t, err)

		// Should be invalid
		require.False(t, metadata.IsValid(), "Metadata should be invalid for deleted file")
	})
}

func TestSetFromTemplate(t *testing.T) {
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "extract.yaml")

	// Create a test file
	err := os.WriteFile(tmpFile, []byte("id: extract-test"), 0644)
	require.NoError(t, err)

	cache, err := NewIndex(tmpDir)
	require.NoError(t, err)

	t.Run("Basic metadata extraction", func(t *testing.T) {
		template := &templates.Template{
			ID: "extract-test",
			Info: model.Info{
				Name:        "Extract Test Template",
				Authors:     stringslice.StringSlice{Value: "author1,author2"},
				Tags:        stringslice.StringSlice{Value: "tag1,tag2"},
				Description: "Test description",
				SeverityHolder: severity.Holder{
					Severity: severity.High,
				},
			},
			SelfContained:    true,
			Verified:         true,
			TemplateVerifier: "test-verifier",
		}

		metadata, ok := cache.SetFromTemplate(tmpFile, template)
		require.True(t, ok, "Failed to set metadata from template")
		require.NotNil(t, metadata, "Metadata should not be nil")

		// Verify core fields
		require.Equal(t, "extract-test", metadata.ID)
		require.Equal(t, tmpFile, metadata.FilePath)

		// Verify Info fields
		require.Equal(t, "Extract Test Template", metadata.Name)
		require.Equal(t, []string{"author1,author2"}, metadata.Authors)
		require.Equal(t, []string{"tag1,tag2"}, metadata.Tags)
		require.Equal(t, "high", metadata.Severity)

		// Verify flags
		require.True(t, metadata.Verified)
		require.Equal(t, "test-verifier", metadata.TemplateVerifier)
	})

	t.Run("HTTP protocol detection", func(t *testing.T) {
		// Create a separate test file for this test
		httpFile := filepath.Join(tmpDir, "http-test.yaml")
		err := os.WriteFile(httpFile, []byte("id: http-test"), 0644)
		require.NoError(t, err)

		template := &templates.Template{
			ID: "http-test",
			Info: model.Info{
				Name:    "HTTP Test",
				Authors: stringslice.StringSlice{Value: "tester"},
				SeverityHolder: severity.Holder{
					Severity: severity.Medium,
				},
			},
			RequestsHTTP: []*http.Request{{Method: http.HTTPMethodTypeHolder{MethodType: http.HTTPGet}}},
		}

		metadata, ok := cache.SetFromTemplate(httpFile, template)
		require.True(t, ok)
		require.NotNil(t, metadata)
		require.Equal(t, "http", metadata.ProtocolType)
	})

	t.Run("Extract with missing file", func(t *testing.T) {
		template := &templates.Template{
			ID: "missing-test",
			Info: model.Info{
				Name:    "Missing File Test",
				Authors: stringslice.StringSlice{Value: "tester"},
				SeverityHolder: severity.Holder{
					Severity: severity.Low,
				},
			},
		}

		metadata, ok := cache.SetFromTemplate("/nonexistent/file.yaml", template)
		require.False(t, ok, "Should return false for nonexistent file")
		require.NotNil(t, metadata, "Metadata should still be returned")
	})
}

func TestMetadataMatchingHelpers(t *testing.T) {
	metadata := &Metadata{
		Tags:         []string{"cve", "rce", "apache"},
		Authors:      []string{"pdteam", "geeknik"},
		Severity:     "critical",
		ProtocolType: "http",
	}

	t.Run("HasTag", func(t *testing.T) {
		require.True(t, metadata.HasTag("cve"))
		require.True(t, metadata.HasTag("rce"))
		require.True(t, metadata.HasTag("apache"))
		require.False(t, metadata.HasTag("xxe"))
		require.False(t, metadata.HasTag(""))
	})

	t.Run("HasAuthor", func(t *testing.T) {
		require.True(t, metadata.HasAuthor("pdteam"))
		require.True(t, metadata.HasAuthor("geeknik"))
		require.False(t, metadata.HasAuthor("unknown"))
		require.False(t, metadata.HasAuthor(""))
	})

	t.Run("MatchesSeverity", func(t *testing.T) {
		require.True(t, metadata.MatchesSeverity(severity.Critical))
		require.False(t, metadata.MatchesSeverity(severity.High))
		require.False(t, metadata.MatchesSeverity(severity.Medium))
		require.False(t, metadata.MatchesSeverity(severity.Low))
		require.False(t, metadata.MatchesSeverity(severity.Info))
	})

	t.Run("MatchesProtocol", func(t *testing.T) {
		require.True(t, metadata.MatchesProtocol(types.HTTPProtocol))
		require.False(t, metadata.MatchesProtocol(types.DNSProtocol))
		require.False(t, metadata.MatchesProtocol(types.FileProtocol))
		require.False(t, metadata.MatchesProtocol(types.NetworkProtocol))
	})

	t.Run("Empty metadata", func(t *testing.T) {
		emptyMetadata := &Metadata{}
		require.False(t, emptyMetadata.HasTag("any"))
		require.False(t, emptyMetadata.HasAuthor("any"))
	})
}

func TestCacheConcurrency(t *testing.T) {
	tmpDir := t.TempDir()
	cache, err := NewIndex(tmpDir)
	require.NoError(t, err)

	// Test concurrent writes
	t.Run("Concurrent Set", func(t *testing.T) {
		done := make(chan bool)
		for i := 0; i < 10; i++ {
			go func(id int) {
				metadata := &Metadata{
					ID:       string(rune('a' + id)),
					FilePath: filepath.Join("/tmp", string(rune('a'+id))+".yaml"),
				}
				cache.Set(metadata.FilePath, metadata)
				done <- true
			}(i)
		}

		// Wait for all goroutines
		for i := 0; i < 10; i++ {
			<-done
		}

		require.Equal(t, 10, cache.Size(), "All concurrent writes should succeed")
	})

	// Test concurrent reads
	t.Run("Concurrent Has", func(t *testing.T) {
		metadata := &Metadata{
			ID:       "concurrent-test",
			FilePath: "/tmp/concurrent.yaml",
		}
		cache.Set(metadata.FilePath, metadata)

		done := make(chan bool)
		for i := 0; i < 20; i++ {
			go func() {
				_ = cache.Has(metadata.FilePath)
				done <- true
			}()
		}

		// Wait for all goroutines
		for i := 0; i < 20; i++ {
			<-done
		}
	})

	t.Run("Concurrent Save", func(t *testing.T) {
		errs := make(chan error, 10)
		for range 10 {
			go func() {
				errs <- cache.Save()
			}()
		}

		for range 10 {
			require.NoError(t, <-errs)
		}
	})
}

// Two indexes over one cache directory, as two SDK engines in one process
// have, each hold their own mutex, so their saves can run at the same time.
func TestCacheConcurrentSaveAcrossIndexes(t *testing.T) {
	tmpDir := t.TempDir()

	const (
		rounds  = 20
		indexes = 2
		entries = 2000
	)

	// What each index of the last round set, by index.
	var written []map[string]*Metadata
	for round := range rounds {
		written = make([]map[string]*Metadata, indexes)
		errs := make(chan error, indexes)
		for id := range indexes {
			own := make(map[string]*Metadata, entries)
			written[id] = own
			go func() {
				cache, err := NewIndex(tmpDir)
				if err != nil {
					errs <- err
					return
				}
				for n := range entries {
					path := filepath.Join("/tmp", fmt.Sprintf("%d-%d-%d.yaml", round, id, n))
					own[path] = &Metadata{ID: fmt.Sprintf("t-%d", n), FilePath: path}
					cache.Set(path, own[path])
				}
				errs <- cache.Save()
			}()
		}

		for range indexes {
			require.NoError(t, <-errs, "Concurrent saves of two indexes should both succeed")
		}
	}

	tmpFiles, err := filepath.Glob(filepath.Join(tmpDir, IndexFileName+".*.tmp"))
	require.NoError(t, err)
	require.Empty(t, tmpFiles, "Temporary files should not exist after the saves")

	// The file left in place is one index's whole snapshot of the last round,
	// never a mix of the two.
	file, err := os.Open(filepath.Join(tmpDir, IndexFileName))
	require.NoError(t, err)
	defer func() { _ = file.Close() }()

	var snapshot cacheSnapshot
	require.NoError(t, gob.NewDecoder(file).Decode(&snapshot))
	require.Len(t, snapshot.Data, entries)
	whole := slices.ContainsFunc(written, func(own map[string]*Metadata) bool {
		return reflect.DeepEqual(own, snapshot.Data)
	})
	require.True(t, whole, "The cache file should hold exactly what one index of the last round set")
}

func TestCacheSize(t *testing.T) {
	tmpDir := t.TempDir()
	cache, err := NewIndex(tmpDir)
	require.NoError(t, err)

	require.Equal(t, 0, cache.Size(), "New cache should have size 0")

	// Add entries
	for i := 0; i < 5; i++ {
		metadata := &Metadata{
			ID:       string(rune('a' + i)),
			FilePath: filepath.Join("/tmp", string(rune('a'+i))+".yaml"),
		}
		cache.Set(metadata.FilePath, metadata)
	}

	require.Equal(t, 5, cache.Size(), "Cache should have size 5 after adding 5 entries")

	// Delete entries
	cache.Delete(filepath.Join("/tmp", "a.yaml"))
	cache.Delete(filepath.Join("/tmp", "b.yaml"))

	require.Equal(t, 3, cache.Size(), "Cache should have size 3 after deleting 2 entries")

	// Clear cache
	cache.Clear()
	require.Equal(t, 0, cache.Size(), "Cache should have size 0 after Clear")
}

func TestCacheGetWithValidFile(t *testing.T) {
	tmpDir := t.TempDir()
	cache, err := NewIndex(tmpDir)
	require.NoError(t, err)

	// Create a real file for testing validation
	tmpFile := filepath.Join(tmpDir, "test.yaml")
	err = os.WriteFile(tmpFile, []byte("id: test"), 0644)
	require.NoError(t, err)

	info, err := os.Stat(tmpFile)
	require.NoError(t, err)

	metadata := &Metadata{
		ID:       "test",
		FilePath: tmpFile,
		ModTime:  info.ModTime(),
		Name:     "Test Template",
	}

	// Set and get should work with valid file
	cache.Set(metadata.FilePath, metadata)
	retrieved, found := cache.Get(metadata.FilePath)
	require.True(t, found, "Should find entry with valid file")
	require.NotNil(t, retrieved, "Retrieved metadata should not be nil")
	require.Equal(t, metadata.ID, retrieved.ID)
}

func TestCacheSaveErrorHandling(t *testing.T) {
	tmpDir := t.TempDir()
	cache, err := NewIndex(tmpDir)
	require.NoError(t, err)

	metadata := &Metadata{
		ID:       "test",
		FilePath: filepath.Join("/tmp", "test.yaml"),
	}
	cache.Set(metadata.FilePath, metadata)

	// Remove the cache directory to force an error: Save creates its temp
	// file beside the cache file.
	require.NoError(t, os.RemoveAll(tmpDir))

	err = cache.Save()
	require.Error(t, err, "Save should fail when temp file cannot be created")
}

func TestNewCacheWithInvalidDirectory(t *testing.T) {
	// Try to create cache in a file path (should fail)
	tmpFile := filepath.Join(t.TempDir(), "file.txt")
	err := os.WriteFile(tmpFile, []byte("test"), 0644)
	require.NoError(t, err)

	cache, err := NewIndex(tmpFile)
	require.Error(t, err, "NewCache should fail when path is a file")
	require.Nil(t, cache, "Cache should be nil on error")
}

func TestCacheLoadCorruptedRemoval(t *testing.T) {
	tmpDir := t.TempDir()
	cacheFile := filepath.Join(tmpDir, IndexFileName)

	// Create corrupted cache file with invalid gob data
	err := os.WriteFile(cacheFile, []byte("this is not valid gob encoding at all!"), 0644)
	require.NoError(t, err)

	// Verify file exists before Load
	_, err = os.Stat(cacheFile)
	require.NoError(t, err, "Corrupted file should exist")

	// Load should not error but should remove corrupted file
	cache, err := NewIndex(tmpDir)
	require.NoError(t, err)

	err = cache.Load()
	require.NoError(t, err, "Load should not return error for corrupted file")

	// Verify corrupted file was removed
	_, err = os.Stat(cacheFile)
	require.True(t, os.IsNotExist(err), "Corrupted file should be removed")
	require.Equal(t, 0, cache.Size(), "Cache should be empty after loading corrupted file")
}

func TestMetadataExtractionWithNilClassification(t *testing.T) {
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "test.yaml")
	err := os.WriteFile(tmpFile, []byte("id: test"), 0644)
	require.NoError(t, err)

	template := &templates.Template{
		ID: "nil-classification",
		Info: model.Info{
			Name:    "Template without classification",
			Authors: stringslice.StringSlice{Value: "tester"},
			SeverityHolder: severity.Holder{
				Severity: severity.Medium,
			},
			Classification: nil, // Explicitly nil
		},
	}

	cache, err := NewIndex(tmpDir)
	require.NoError(t, err)

	metadata, ok := cache.SetFromTemplate(tmpFile, template)
	require.True(t, ok)
	require.NotNil(t, metadata)
}

func TestCachePersistenceWithLargeDataset(t *testing.T) {
	tmpDir := t.TempDir()
	cache, err := NewIndex(tmpDir)
	require.NoError(t, err)

	// Add 100 entries to test bulk operations
	for i := 0; i < 100; i++ {
		metadata := &Metadata{
			ID:       fmt.Sprintf("template-%d", i),
			FilePath: filepath.Join("/tmp", fmt.Sprintf("template-%d.yaml", i)),
			Name:     fmt.Sprintf("Template %d", i),
			Authors:  []string{fmt.Sprintf("author%d", i)},
			Tags:     []string{"tag1", "tag2", "tag3"},
			Severity: "high",
		}
		cache.Set(metadata.FilePath, metadata)
	}

	require.Equal(t, 100, cache.Size(), "Cache should contain 100 entries")

	// Save to disk
	err = cache.Save()
	require.NoError(t, err)

	// Load into new cache
	cache2, err := NewIndex(tmpDir)
	require.NoError(t, err)
	err = cache2.Load()
	require.NoError(t, err)

	require.Equal(t, 100, cache2.Size(), "Loaded cache should contain 100 entries")

	// Verify a sample entry
	found := cache2.Has(filepath.Join("/tmp", "template-50.yaml"))
	require.True(t, found, "Should find sample entry")
}

func TestMetadataHelperMethods(t *testing.T) {
	metadata := &Metadata{
		ID:           "helper-test",
		Tags:         []string{},
		Authors:      []string{},
		Severity:     "",
		ProtocolType: "",
	}

	t.Run("Empty tags", func(t *testing.T) {
		require.False(t, metadata.HasTag("anytag"))
	})

	t.Run("Empty authors", func(t *testing.T) {
		require.False(t, metadata.HasAuthor("anyauthor"))
	})

	t.Run("Empty severity", func(t *testing.T) {
		require.False(t, metadata.MatchesSeverity(severity.Critical))
	})

	t.Run("Empty protocol", func(t *testing.T) {
		require.False(t, metadata.MatchesProtocol(types.HTTPProtocol))
	})
}

func TestMultipleProtocolsDetection(t *testing.T) {
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "multi.yaml")
	err := os.WriteFile(tmpFile, []byte("id: multi"), 0644)
	require.NoError(t, err)

	// Template with multiple protocol types
	template := &templates.Template{
		ID: "multi-protocol",
		Info: model.Info{
			Name:    "Multi Protocol Template",
			Authors: stringslice.StringSlice{Value: "tester"},
			SeverityHolder: severity.Holder{
				Severity: severity.High,
			},
		},
		RequestsHTTP:     []*http.Request{{Method: http.HTTPMethodTypeHolder{MethodType: http.HTTPGet}}},
		RequestsHeadless: []*headless.Request{{}},
		RequestsCode:     []*code.Request{{}},
	}

	cache, err := NewIndex(tmpDir)
	require.NoError(t, err)

	metadata, ok := cache.SetFromTemplate(tmpFile, template)
	require.True(t, ok)
	require.NotNil(t, metadata)
	require.Equal(t, "http", metadata.ProtocolType, "Primary protocol should be http")
}

func TestNewMetadataFromTemplate(t *testing.T) {
	tmpl := &templates.Template{
		ID: "test-template",
		Info: model.Info{
			Name:    "Test Template",
			Authors: stringslice.StringSlice{Value: []string{"author"}},
			Tags:    stringslice.StringSlice{Value: []string{"tag"}},
			SeverityHolder: severity.Holder{
				Severity: severity.Low,
			},
			Metadata: map[string]any{"product": " Tomcat "},
		},
		Verified:         true,
		TemplateVerifier: "verifier",
	}

	path := "/tmp/test.yaml"
	metadata := NewMetadataFromTemplate(path, tmpl)

	require.Equal(t, tmpl.ID, metadata.ID)
	require.Equal(t, path, metadata.FilePath)
	require.Equal(t, tmpl.Info.Name, metadata.Name)
	require.Equal(t, tmpl.Info.Authors.ToSlice(), metadata.Authors)
	require.Equal(t, tmpl.Info.Tags.ToSlice(), metadata.Tags)
	require.Equal(t, tmpl.Info.SeverityHolder.Severity.String(), metadata.Severity)
	require.Equal(t, tmpl.Type().String(), metadata.ProtocolType)
	require.Equal(t, tmpl.Verified, metadata.Verified)
	require.Equal(t, tmpl.TemplateVerifier, metadata.TemplateVerifier)
	require.Equal(t, "tomcat", metadata.Product)
}
