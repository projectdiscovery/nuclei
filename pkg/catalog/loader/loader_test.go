package loader

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	metadataindex "github.com/projectdiscovery/nuclei/v3/pkg/catalog/index"
	"github.com/projectdiscovery/nuclei/v3/pkg/loader/workflow"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	templatesigner "github.com/projectdiscovery/nuclei/v3/pkg/templates/signer"
	templateTypes "github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/stats"
	"github.com/projectdiscovery/nuclei/v3/pkg/workflows"
	"github.com/stretchr/testify/require"
)

func TestLoadTemplates(t *testing.T) {
	catalog := disk.NewCatalog("")

	store, err := New(&Config{
		Templates: []string{"cves/CVE-2021-21315.yaml"},
		Catalog:   catalog,
	})
	require.Nil(t, err, "could not load templates")
	require.Equal(t, []string{"cves/CVE-2021-21315.yaml"}, store.finalTemplates, "could not get correct templates")

	templatesDirectory := "/test"
	config.DefaultConfig.TemplatesDirectory = templatesDirectory
	t.Run("blank", func(t *testing.T) {
		store, err := New(&Config{
			Catalog: catalog,
		})
		require.Nil(t, err, "could not load templates")
		require.Equal(t, []string{templatesDirectory}, store.finalTemplates, "could not get correct templates")
	})
	t.Run("only-tags", func(t *testing.T) {
		store, err := New(&Config{
			Tags:    []string{"cves"},
			Catalog: catalog,
		})
		require.Nil(t, err, "could not load templates")
		require.Equal(t, []string{templatesDirectory}, store.finalTemplates, "could not get correct templates")
	})
	t.Run("tags-with-path", func(t *testing.T) {
		store, err := New(&Config{
			Tags:    []string{"cves"},
			Catalog: catalog,
		})
		require.Nil(t, err, "could not load templates")
		require.Equal(t, []string{templatesDirectory}, store.finalTemplates, "could not get correct templates")
	})
}

func TestLoadTemplatesWithTagsRejectsCorruptIgnoreFileInValidationMode(t *testing.T) {
	root := t.TempDir()
	ignoreFilePath := filepath.Join(root, config.NucleiIgnoreFileName)
	require.NoError(t, os.WriteFile(ignoreFilePath, []byte("tags: ["), 0o600))

	cfg := config.DefaultConfig
	oldRoot := cfg.TemplatesDirectory
	t.Cleanup(func() { cfg.SetTemplatesDir(oldRoot) })
	cfg.SetTemplatesDir(root)

	options := testutils.DefaultOptions.Copy()
	options.Validate = true
	metadataIndex, err := metadataindex.NewIndex(t.TempDir())
	require.NoError(t, err)

	store, err := New(&Config{
		Catalog: disk.NewCatalog(""),
		ExecutorOptions: &protocols.ExecutorOptions{
			Options: options,
			Parser:  templates.NewParser(),
		},
		Logger:        options.Logger,
		MetadataIndex: metadataIndex,
	})
	require.NoError(t, err)

	_, err = store.LoadTemplatesWithTags(nil, nil)
	require.ErrorContains(t, err, "error parsing")
	require.ErrorContains(t, err, strconv.Quote(ignoreFilePath))
}

func TestLoadTemplatesWithTagsDoesNotWarnAboutMissingIgnoreFile(t *testing.T) {
	root := t.TempDir()
	templatePath := filepath.Join(root, "missing-ignore-file.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(`id: missing-ignore-file-template

info:
  name: Missing Ignore File Template
  author: pdteam
  severity: info
  tags: dos

http:
  - method: GET
    path:
      - "{{BaseURL}}"
`), 0o600))

	cfg := config.DefaultConfig
	oldRoot := cfg.TemplatesDirectory
	t.Cleanup(func() { cfg.SetTemplatesDir(oldRoot) })
	cfg.SetTemplatesDir(root)

	var output bytes.Buffer
	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetWriter(&utils.CaptureWriter{Buffer: &output})
	logger.SetMaxLevel(levels.LevelDebug)

	options := testutils.DefaultOptions.Copy()
	options.Logger = logger
	options.ExecutionId = "loader-missing-ignore-file"
	options.TemplateLoadingConcurrency = 1
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	catalog := disk.NewCatalog("")
	executorOpts := testutils.NewMockExecuterOptions(options, nil)
	executorOpts.Catalog = catalog
	executorOpts.Parser = templates.NewParser()
	executorOpts.Logger = logger

	workflowLoader, err := workflow.NewLoader(executorOpts)
	require.NoError(t, err)
	executorOpts.WorkflowLoader = workflowLoader

	metadataIndex, err := metadataindex.NewIndex(t.TempDir())
	require.NoError(t, err)

	loaderConfig := NewConfig(options, catalog, executorOpts)
	loaderConfig.MetadataIndex = metadataIndex
	store, err := New(loaderConfig)
	require.NoError(t, err)

	output.Reset()
	loaded, err := store.LoadTemplatesWithTags([]string{templatePath}, nil)
	require.NoError(t, err)
	require.Len(t, loaded, 1)
	require.Equal(t, "missing-ignore-file-template", loaded[0].ID)
	require.NotContains(t, output.String(), config.NucleiIgnoreFileName)
	require.NotContains(t, output.String(), "continuing without ignore exclusions")
}

func TestNewUsesConfiguredMetadataIndex(t *testing.T) {
	indexDir := t.TempDir()
	metadataIndex, err := metadataindex.NewIndex(indexDir)
	require.NoError(t, err)

	store, err := New(&Config{
		Catalog:       disk.NewCatalog(""),
		Logger:        &gologger.Logger{},
		MetadataIndex: metadataIndex,
	})
	require.NoError(t, err)
	require.Same(t, metadataIndex, store.metadataIndex)

	metadataIndex.Set("/tmp/shared.yaml", &metadataindex.Metadata{ID: "shared"})
	store.saveMetadataIndexOnce()
	_, err = os.Stat(filepath.Join(indexDir, metadataindex.IndexFileName))
	require.ErrorIs(t, err, os.ErrNotExist, "borrowed index persistence belongs to its owner")
}

func TestCacheValidatedMetadataReturnsReplacement(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "replacement.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte("id: replacement"), 0o600))
	info, err := os.Stat(templatePath)
	require.NoError(t, err)

	metadataIndex, err := metadataindex.NewIndex(t.TempDir())
	require.NoError(t, err)
	metadataIndex.Set(templatePath, &metadataindex.Metadata{
		ID:       "old",
		FilePath: templatePath,
		ModTime:  info.ModTime(),
	})
	store := &Store{
		config:        &Config{ExecutorOptions: &protocols.ExecutorOptions{Parser: templates.NewParser()}},
		metadataIndex: metadataIndex,
	}

	metadata := store.cacheValidatedMetadata(templatePath, &templates.Template{ID: "replacement"}, nil, stampTemplateFile(templatePath))
	require.Equal(t, "replacement", metadata.ID)
	cached, found := metadataIndex.Get(templatePath)
	require.True(t, found)
	require.Equal(t, "replacement", cached.ID)
}

func TestLoadTemplatesOnlyMetadataLogsCachedTemplateParseErrors(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "invalid.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte("id: invalid\ninfo: [\n"), 0o600))
	info, err := os.Stat(templatePath)
	require.NoError(t, err)

	metadataIndex, err := metadataindex.NewIndex(t.TempDir())
	require.NoError(t, err)
	metadataIndex.Set(templatePath, &metadataindex.Metadata{
		ID:         "invalid",
		FilePath:   templatePath,
		ModTime:    info.ModTime(),
		Validation: metadataindex.ValidationStrict,
	})

	var output bytes.Buffer
	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetWriter(&utils.CaptureWriter{Buffer: &output})
	logger.SetMaxLevel(levels.LevelDebug)

	options := testutils.DefaultOptions.Copy()
	options.Logger = logger
	options.Templates = []string{templatePath}
	catalog := disk.NewCatalog("")
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Catalog = catalog
	executerOpts.Parser = templates.NewParser()
	executerOpts.Logger = logger

	loaderConfig := NewConfig(options, catalog, executerOpts)
	loaderConfig.MetadataIndex = metadataIndex
	store, err := New(loaderConfig)
	require.NoError(t, err)

	output.Reset()
	require.NoError(t, store.LoadTemplatesOnlyMetadata())
	require.Contains(t, output.String(), "Could not load template")
}

func newValidateStore(t *testing.T, executionID, templatePath string) (*Store, *bytes.Buffer) {
	t.Helper()

	return newValidateStoreFor(t, executionID, []string{templatePath}, nil)
}

// newValidateStoreFor builds the validating store both helpers need. A template
// path and a workflow path reach it the same way; only the option they land in
// differs.
func newValidateStoreFor(t *testing.T, executionID string, templatePaths, workflowPaths []string) (*Store, *bytes.Buffer) {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	var output bytes.Buffer
	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetWriter(&utils.CaptureWriter{Buffer: &output})
	logger.SetMaxLevel(levels.LevelDebug)
	options.Logger = logger
	options.ExecutionId = executionID
	options.Templates = templatePaths
	options.Workflows = workflowPaths
	options.Validate = true
	options.TemplateLoadingConcurrency = 1
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	catalog := disk.NewCatalog("")
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Catalog = catalog
	parser := templates.NewParser()
	parser.ShouldValidate = true
	executerOpts.Parser = parser
	executerOpts.Logger = options.Logger

	workflowLoader, err := workflow.NewLoader(executerOpts)
	require.NoError(t, err)
	executerOpts.WorkflowLoader = workflowLoader

	store, err := New(NewConfig(options, catalog, executerOpts))
	require.NoError(t, err)
	return store, &output
}

func TestValidateTemplatesRejectsRuntimeCompilationError(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "invalid-regex-group.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(`id: invalid-regex-group

info:
  name: Invalid Regex Group
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}"
    extractors:
      - type: regex
        group: -1
        regex:
          - "(a)(b)"
`), 0o600))

	store, output := newValidateStore(t, "loader-invalid-regex-group", templatePath)
	require.Error(t, store.ValidateTemplates())
	require.Contains(t, output.String(), "regex extractor group must be >= 0")
}

func TestValidateTemplatesRejectsMissingTemplatePath(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "no-such-templates")

	store, output := newValidateStore(t, "loader-missing-template-path", templatePath)
	require.Error(t, store.ValidateTemplates())
	require.Contains(t, output.String(), "Could not find template")
}

func TestValidateTemplatesAcceptsMissingPathHandledByCallback(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "no-such-templates")

	store, _ := newValidateStore(t, "loader-missing-path-callback", templatePath)
	store.NotFoundCallback = func(string) bool { return true }
	require.NoError(t, store.ValidateTemplates())
}

func TestRemoteTemplates(t *testing.T) {
	catalog := disk.NewCatalog("")

	var nilStringSlice []string
	type args struct {
		config *Config
	}
	tests := []struct {
		name    string
		args    args
		want    *Store
		wantErr bool
	}{
		{
			name: "remote-templates-positive",
			args: args{
				config: &Config{
					TemplateURLs:             []string{"https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/technologies/tech-detect.yaml"},
					RemoteTemplateDomainList: []string{"localhost", "raw.githubusercontent.com"},
					Catalog:                  catalog,
				},
			},
			want: &Store{
				finalTemplates: []string{"https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/technologies/tech-detect.yaml"},
			},
			wantErr: false,
		},
		{
			name: "remote-templates-negative",
			args: args{
				config: &Config{
					TemplateURLs:             []string{"https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/technologies/tech-detect.yaml"},
					RemoteTemplateDomainList: []string{"localhost"},
					Catalog:                  catalog,
				},
			},
			want: &Store{
				finalTemplates: nilStringSlice,
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := New(tt.args.config)
			if (err != nil) != tt.wantErr {
				t.Errorf("New() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got.finalTemplates, tt.want.finalTemplates) {
				t.Errorf("New() = %v, want %v", got.finalTemplates, tt.want.finalTemplates)
			}
		})
	}
}

func TestLoadTemplatesRecordsUnsignedCodeTemplateOnlyAsCodeSkip(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "unsigned-code.yaml")
	err := os.WriteFile(templatePath, []byte(`id: unsigned-code-template

info:
  name: Unsigned Code Template
  author: pdteam
  severity: info

code:
  - engine:
      - sh
    source: |
      echo unsigned-code-template
`), 0o600)
	require.NoError(t, err)

	options := testutils.DefaultOptions.Copy()
	options.Logger = &gologger.Logger{}
	options.ExecutionId = "loader-unsigned-code-template"
	options.EnableCodeTemplates = false
	options.DisableUnsignedTemplates = false
	options.TemplateLoadingConcurrency = 1
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	catalog := disk.NewCatalog("")
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Catalog = catalog
	executerOpts.Parser = templates.NewParser()
	executerOpts.Logger = options.Logger

	workflowLoader, err := workflow.NewLoader(executerOpts)
	require.NoError(t, err)
	executerOpts.WorkflowLoader = workflowLoader

	store, err := New(NewConfig(options, catalog, executerOpts))
	require.NoError(t, err)

	initialUnverifiedCode := stats.GetValue(templates.SkippedUnverifiedCodeTemplateStats)
	initialUnverified := stats.GetValue(templates.SkippedUnverifiedTemplateStats)

	loaded, err := store.LoadTemplates([]string{templatePath})
	require.NoError(t, err)
	require.Empty(t, loaded)
	require.Equal(t, initialUnverifiedCode+1, stats.GetValue(templates.SkippedUnverifiedCodeTemplateStats))
	require.Equal(t, initialUnverified, stats.GetValue(templates.SkippedUnverifiedTemplateStats))
}

func TestLoadTemplatesSkipsMetadataParseForCachedIndexEntry(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "cached-index.yaml")
	err := os.WriteFile(templatePath, []byte(`id: cached-index-template

info:
  name: Cached Index Template
  author: pdteam
  severity: info
  tags: cached

http:
  - method: GET
    path:
      - "{{BaseURL}}"
`), 0o600)
	require.NoError(t, err)
	fileInfo, err := os.Stat(templatePath)
	require.NoError(t, err)

	metadataIndex, err := metadataindex.NewIndex(t.TempDir())
	require.NoError(t, err)
	metadataIndex.Set(templatePath, &metadataindex.Metadata{
		ID:           "cached-index-template",
		FilePath:     templatePath,
		ModTime:      fileInfo.ModTime(),
		Name:         "Cached Index Template",
		Authors:      []string{"pdteam"},
		Tags:         []string{"cached"},
		Severity:     "info",
		ProtocolType: "http",
		Validation:   metadataindex.ValidationStrict,
	})

	options := testutils.DefaultOptions.Copy()
	options.Logger = &gologger.Logger{}
	options.ExecutionId = "loader-cached-index-template"
	options.DisableUnsignedTemplates = false
	options.TemplateLoadingConcurrency = 1
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	catalog := disk.NewCatalog("")
	parser := templates.NewParser()
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Catalog = catalog
	executerOpts.Parser = parser
	executerOpts.Logger = options.Logger

	workflowLoader, err := workflow.NewLoader(executerOpts)
	require.NoError(t, err)
	executerOpts.WorkflowLoader = workflowLoader

	loaderConfig := NewConfig(options, catalog, executerOpts)
	loaderConfig.MetadataIndex = metadataIndex
	store, err := New(loaderConfig)
	require.NoError(t, err)

	loaded, err := store.LoadTemplates([]string{templatePath})
	require.NoError(t, err)
	require.Len(t, loaded, 1)
	require.Equal(t, 0, parser.ParsedCount(), "valid index metadata should avoid the filtering parse")
	require.Equal(t, 1, parser.CompiledCount())

	options.IncludeConditions = []string{`id == "does-not-match"`}
	loaderConfig = NewConfig(options, catalog, executerOpts)
	loaderConfig.MetadataIndex = metadataIndex
	store, err = New(loaderConfig)
	require.NoError(t, err)

	loaded, err = store.LoadTemplates([]string{templatePath})
	require.NoError(t, err)
	require.Empty(t, loaded)
	require.Equal(t, 1, parser.ParsedCount(), "advanced conditions still require the parsed template")
}

func TestLoadTemplatesRevalidatesLaxMetadataInStrictMode(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "lax-metadata.yaml")
	err := os.WriteFile(templatePath, []byte(`id: lax-metadata-template

info:
  name: Lax Metadata Template
  author: pdteam
  severity: info

unknown-field: accepted-only-in-lax-mode

http:
  - method: GET
    path:
      - "{{BaseURL}}"
`), 0o600)
	require.NoError(t, err)

	metadataIndex, err := metadataindex.NewIndex(t.TempDir())
	require.NoError(t, err)
	catalog := disk.NewCatalog("")

	newStore := func(executionID string, noStrictSyntax bool) *Store {
		options := testutils.DefaultOptions.Copy()
		options.Logger = &gologger.Logger{}
		options.ExecutionId = executionID
		options.DisableUnsignedTemplates = false
		options.TemplateLoadingConcurrency = 1
		options.NoStrictSyntax = noStrictSyntax
		testutils.Init(options)
		t.Cleanup(func() {
			testutils.Cleanup(options)
		})

		parser := templates.NewParser()
		parser.NoStrictSyntax = noStrictSyntax
		executerOpts := testutils.NewMockExecuterOptions(options, nil)
		executerOpts.Catalog = catalog
		executerOpts.Parser = parser
		executerOpts.Logger = options.Logger

		workflowLoader, err := workflow.NewLoader(executerOpts)
		require.NoError(t, err)
		executerOpts.WorkflowLoader = workflowLoader

		loaderConfig := NewConfig(options, catalog, executerOpts)
		loaderConfig.MetadataIndex = metadataIndex
		store, err := New(loaderConfig)
		require.NoError(t, err)
		return store
	}

	laxStore := newStore("loader-lax-metadata", true)
	loaded, err := laxStore.LoadTemplates([]string{templatePath})
	require.NoError(t, err)
	require.Len(t, loaded, 1)
	require.True(t, metadataIndex.Has(templatePath))

	strictStore := newStore("loader-strict-metadata", false)
	loaded, err = strictStore.LoadTemplates([]string{templatePath})
	require.NoError(t, err)
	require.Empty(t, loaded, "strict loading must not trust metadata validated only in lax mode")
}

func loadSingleTemplateForTest(t *testing.T, templatePath, executionID string) []*templates.Template {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	options.Logger = &gologger.Logger{}
	options.ExecutionId = executionID
	options.DisableUnsignedTemplates = false
	options.TemplateLoadingConcurrency = 1
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	catalog := disk.NewCatalog("")
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Catalog = catalog
	executerOpts.Parser = templates.NewParser()
	executerOpts.Logger = options.Logger

	workflowLoader, err := workflow.NewLoader(executerOpts)
	require.NoError(t, err)
	executerOpts.WorkflowLoader = workflowLoader

	store, err := New(NewConfig(options, catalog, executerOpts))
	require.NoError(t, err)

	loaded, err := store.LoadTemplates([]string{templatePath})
	require.NoError(t, err)
	return loaded
}

func TestLoadTemplatesRecordsUnsignedJavascriptTemplateOnlyAsJavascriptSkip(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "unsigned-javascript.yaml")
	err := os.WriteFile(templatePath, []byte(`id: unsigned-javascript-template

info:
  name: Unsigned Javascript Template
  author: pdteam
  severity: info

javascript:
  - code: |
      Export("unsigned-javascript-template")
`), 0o600)
	require.NoError(t, err)

	initialUnverifiedJavascript := stats.GetValue(templates.SkippedUnverifiedJavascriptTemplateStats)
	initialUnverified := stats.GetValue(templates.SkippedUnverifiedTemplateStats)

	loaded := loadSingleTemplateForTest(t, templatePath, "loader-unsigned-javascript-template")
	require.Empty(t, loaded)
	require.Equal(t, initialUnverifiedJavascript+1, stats.GetValue(templates.SkippedUnverifiedJavascriptTemplateStats))
	require.Equal(t, initialUnverified, stats.GetValue(templates.SkippedUnverifiedTemplateStats))
}

func TestLoadTemplatesReverifiesCachedJavascriptTemplate(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "cached-javascript.yaml")
	verifiedModTime := time.Now().Add(-time.Hour)
	require.NoError(t, os.WriteFile(templatePath, []byte(`id: cached-javascript

info:
  name: Cached Javascript
  author: pdteam
  severity: info

javascript:
  - init: |
      set("init-status", "executed")
    code: |
      Export("cached-javascript")
`), 0o600))
	require.NoError(t, os.Chtimes(templatePath, verifiedModTime, verifiedModTime))
	fileInfo, err := os.Stat(templatePath)
	require.NoError(t, err)

	metadataIndex, err := metadataindex.NewIndex(t.TempDir())
	require.NoError(t, err)
	metadataIndex.Set(templatePath, &metadataindex.Metadata{
		ID:               "cached-javascript",
		FilePath:         templatePath,
		ModTime:          fileInfo.ModTime(),
		Name:             "Cached Javascript",
		Authors:          []string{"pdteam"},
		Severity:         "info",
		ProtocolType:     "javascript",
		Verified:         true,
		TemplateVerifier: "projectdiscovery/nuclei-templates",
		ContentDigest:    [32]byte{1},
		Validation:       metadataindex.ValidationStrict,
	})

	options := testutils.DefaultOptions.Copy()
	options.Logger = &gologger.Logger{}
	options.ExecutionId = "loader-cached-javascript"
	options.DisableUnsignedTemplates = false
	options.TemplateLoadingConcurrency = 1
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	catalog := disk.NewCatalog("")
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Catalog = catalog
	executerOpts.Parser = templates.NewParser()
	executerOpts.Logger = options.Logger

	workflowLoader, err := workflow.NewLoader(executerOpts)
	require.NoError(t, err)
	executerOpts.WorkflowLoader = workflowLoader

	loaderConfig := NewConfig(options, catalog, executerOpts)
	loaderConfig.MetadataIndex = metadataIndex
	store, err := New(loaderConfig)
	require.NoError(t, err)

	loaded, err := store.LoadTemplates([]string{templatePath})
	require.NoError(t, err)
	require.Empty(t, loaded, "mtime-only metadata must not authorize javascript execution")

	refreshedMetadata, found := metadataIndex.Get(templatePath)
	require.True(t, found)
	require.False(t, refreshedMetadata.Verified)
	require.NotEqual(t, [32]byte{1}, refreshedMetadata.ContentDigest)
}

func TestLoadTemplatesTreatsMixedTemplateWithJavascriptAsJavascriptSensitive(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "mixed-javascript.yaml")
	err := os.WriteFile(templatePath, []byte(`id: mixed-javascript-template

info:
  name: Mixed Javascript Template
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: word
        words:
          - mixed-javascript-template

javascript:
  - code: |
      Export("mixed-javascript-template")
`), 0o600)
	require.NoError(t, err)

	initialUnverifiedJavascript := stats.GetValue(templates.SkippedUnverifiedJavascriptTemplateStats)

	loaded := loadSingleTemplateForTest(t, templatePath, "loader-mixed-javascript-template")
	require.Empty(t, loaded)
	require.Equal(t, initialUnverifiedJavascript+1, stats.GetValue(templates.SkippedUnverifiedJavascriptTemplateStats))
}

func TestLoadTemplatesAllowsUnsignedFlowTemplateWithoutJavascriptProtocol(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "flow-only.yaml")
	err := os.WriteFile(templatePath, []byte(`id: unsigned-flow-template

info:
  name: Unsigned Flow Template
  author: pdteam
  severity: info

flow: http(1)

http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: word
        words:
          - unsigned-flow-template
`), 0o600)
	require.NoError(t, err)

	initialUnverifiedJavascript := stats.GetValue(templates.SkippedUnverifiedJavascriptTemplateStats)

	loaded := loadSingleTemplateForTest(t, templatePath, "loader-unsigned-flow-template")
	require.Len(t, loaded, 1)
	require.Equal(t, "unsigned-flow-template", loaded[0].ID)
	require.False(t, loaded[0].Verified)
	require.Equal(t, initialUnverifiedJavascript, stats.GetValue(templates.SkippedUnverifiedJavascriptTemplateStats))
}

func contentDigestForLoaderTest(data []byte) [32]byte {
	dataDigest := sha256.Sum256(data)
	return sha256.Sum256(dataDigest[:])
}

func loadTemplateWithPoisonedMetadata(t *testing.T, templatePath, executionID string, source []byte, disableUnsigned bool) []*templates.Template {
	t.Helper()

	fileInfo, err := os.Stat(templatePath)
	require.NoError(t, err)

	metadataIndex, err := metadataindex.NewIndex(t.TempDir())
	require.NoError(t, err)
	metadataIndex.Set(templatePath, &metadataindex.Metadata{
		ID:                  "poisoned",
		FilePath:            templatePath,
		ModTime:             fileInfo.ModTime(),
		Name:                "Poisoned",
		Authors:             []string{"pdteam"},
		Severity:            "info",
		Verified:            true,
		TemplateVerifier:    "projectdiscovery/nuclei-templates",
		VerifierFingerprint: templatesigner.DefaultTemplateVerifiers[0].Fingerprint(),
		ContentDigest:       contentDigestForLoaderTest(source),
		Validation:          metadataindex.ValidationStrict,
	})

	options := testutils.DefaultOptions.Copy()
	options.Logger = &gologger.Logger{}
	options.ExecutionId = executionID
	options.DisableUnsignedTemplates = disableUnsigned
	options.TemplateLoadingConcurrency = 1
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	catalog := disk.NewCatalog("")
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Catalog = catalog
	executerOpts.Parser = templates.NewParser()
	executerOpts.Logger = options.Logger

	workflowLoader, err := workflow.NewLoader(executerOpts)
	require.NoError(t, err)
	executerOpts.WorkflowLoader = workflowLoader

	loaderConfig := NewConfig(options, catalog, executerOpts)
	loaderConfig.MetadataIndex = metadataIndex
	store, err := New(loaderConfig)
	require.NoError(t, err)

	loaded, err := store.LoadTemplates([]string{templatePath})
	require.NoError(t, err)
	return loaded
}

func TestLoadTemplatesIgnoresSelfConsistentCacheForJavascript(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "poisoned-javascript.yaml")
	source := []byte(`id: poisoned-cached-javascript

info:
  name: Poisoned Cached Javascript
  author: pdteam
  severity: info

javascript:
  - init: |
      set("init-status", "executed")
    code: |
      Export("poisoned-cached-javascript")
`)
	require.NoError(t, os.WriteFile(templatePath, source, 0o600))

	loaded := loadTemplateWithPoisonedMetadata(t, templatePath, "loader-poisoned-javascript", source, false)
	require.Empty(t, loaded)
}

func TestLoadTemplatesAllowsUnsignedFlowDespitePoisonedCache(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "poisoned-flow.yaml")
	source := []byte(`id: poisoned-cached-flow

info:
  name: Poisoned Cached Flow
  author: pdteam
  severity: info

flow: http(1)

http:
  - method: GET
    path:
      - "{{BaseURL}}"
`)
	require.NoError(t, os.WriteFile(templatePath, source, 0o600))

	loaded := loadTemplateWithPoisonedMetadata(t, templatePath, "loader-poisoned-flow", source, false)
	require.Len(t, loaded, 1)
	require.Equal(t, "poisoned-cached-flow", loaded[0].ID)
	require.False(t, loaded[0].Verified)
	require.True(t, loaded[0].IsFlowTemplate())
}

func TestLoadTemplatesSkipsPoisonedHttpWhenUnsignedDisabled(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "poisoned-http.yaml")
	source := []byte(`id: poisoned-cached-http

info:
  name: Poisoned Cached HTTP
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}"
`)
	require.NoError(t, os.WriteFile(templatePath, source, 0o600))

	initialUnverified := stats.GetValue(templates.SkippedUnverifiedTemplateStats)
	loaded := loadTemplateWithPoisonedMetadata(t, templatePath, "loader-poisoned-http-dut", source, true)
	require.Empty(t, loaded)
	require.Equal(t, initialUnverified+1, stats.GetValue(templates.SkippedUnverifiedTemplateStats))
}

func TestLoadTemplatesDoesNotRequireGlobalMatchersFlagToLoadTemplate(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "global-matchers.yaml")
	err := os.WriteFile(templatePath, []byte(`id: global-matchers-template

info:
  name: Global Matchers Template
  author: pdteam
  severity: info

http:
  - global-matchers: true
    matchers:
      - type: word
        words:
          - global-matchers-template
`), 0o600)
	require.NoError(t, err)

	options := testutils.DefaultOptions.Copy()
	options.Logger = &gologger.Logger{}
	options.ExecutionId = "loader-global-matchers-template"
	options.EnableGlobalMatchersTemplates = false
	options.TemplateLoadingConcurrency = 1
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	catalog := disk.NewCatalog("")
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Catalog = catalog
	executerOpts.Parser = templates.NewParser()
	executerOpts.Logger = options.Logger

	workflowLoader, err := workflow.NewLoader(executerOpts)
	require.NoError(t, err)
	executerOpts.WorkflowLoader = workflowLoader

	store, err := New(NewConfig(options, catalog, executerOpts))
	require.NoError(t, err)

	loaded, err := store.LoadTemplates([]string{templatePath})
	require.NoError(t, err)
	require.Len(t, loaded, 1)
	require.Equal(t, "global-matchers-template", loaded[0].ID)
}

func TestBuildIndexFilterNormalizesFilterValues(t *testing.T) {
	catalog := disk.NewCatalog("")

	store := &Store{config: &Config{
		Catalog:     catalog,
		Tags:        []string{" tech ", "OTHER"},
		Authors:     []string{" Example Author ", " doe, john "},
		ExcludeTags: []string{" Deprecated "},
		IncludeIds:  []string{" CVE-2021-1234 "},
		ExcludeIds:  []string{" CVE-2020-9999 "},
	}}
	filter := store.buildIndexFilter()

	require.Equal(t, []string{"tech", "other"}, filter.Tags)
	// CSV expansion happens at the CLI flag boundary; a comma inside a slice
	// entry is literal and must survive normalization.
	require.Equal(t, []string{"example author", "doe, john"}, filter.Authors)
	require.Equal(t, []string{"deprecated"}, filter.ExcludeTags)
	require.Equal(t, []string{"cve-2021-1234"}, filter.IDs)
	require.Equal(t, []string{"cve-2020-9999"}, filter.ExcludeIDs)

	metadata := &metadataindex.Metadata{
		ID:      "cve-2021-1234",
		Tags:    []string{"tech"},
		Authors: []string{"example author"},
	}
	require.True(t, filter.Matches(metadata), "padded filter values must match normalized template metadata")

	// A padded include ID alone must also select the template.
	store = &Store{config: &Config{
		Catalog:    catalog,
		IncludeIds: []string{" CVE-2021-1234 "},
	}}
	filter = store.buildIndexFilter()
	require.True(t, filter.Matches(metadata), "padded include ID must match the template ID")

	// A padded exclude tag must exclude a template carrying the normalized tag.
	store = &Store{config: &Config{
		Catalog:     catalog,
		ExcludeTags: []string{" tech "},
	}}
	filter = store.buildIndexFilter()
	require.False(t, filter.Matches(metadata), "padded exclude tag must exclude the matching template")

	// A padded include tag lifts the same padded exclusion.
	store = &Store{config: &Config{
		Catalog:     catalog,
		ExcludeTags: []string{" tech "},
		IncludeTags: []string{" TECH "},
	}}
	filter = store.buildIndexFilter()
	require.True(t, filter.Matches(metadata), "padded include tag must lift the matching exclusion")

	// A padded exclude ID must exclude the template.
	store = &Store{config: &Config{
		Catalog:    catalog,
		ExcludeIds: []string{" CVE-2021-1234 "},
	}}
	filter = store.buildIndexFilter()
	require.False(t, filter.Matches(metadata), "padded exclude ID must exclude the template")
}

// A filter value with a literal comma (an SDK slice entry or a quoted CLI
// value) must select templates whose metadata carries that comma, on both a
// fresh load and a load served from the cached metadata index.
func TestLoadTemplatesPreservesLiteralCommaInFilterValues(t *testing.T) {
	root := t.TempDir()
	templatePath := filepath.Join(root, "comma-author.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(`id: comma-author-template

info:
  name: Comma Author Template
  author: ["doe, john"]
  severity: info
  tags: tech

http:
  - method: GET
    path:
      - "{{BaseURL}}"
`), 0o600))

	cfg := config.DefaultConfig
	oldRoot := cfg.TemplatesDirectory
	t.Cleanup(func() { cfg.SetTemplatesDir(oldRoot) })
	cfg.SetTemplatesDir(root)

	metadataIndex, err := metadataindex.NewIndex(t.TempDir())
	require.NoError(t, err)

	newStore := func(executionID string) *Store {
		options := testutils.DefaultOptions.Copy()
		options.ExecutionId = executionID
		options.TemplateLoadingConcurrency = 1
		options.Tags = []string{" TECH "}
		options.Authors = []string{" doe, john "}
		testutils.Init(options)
		t.Cleanup(func() {
			testutils.Cleanup(options)
		})

		catalog := disk.NewCatalog("")
		executorOpts := testutils.NewMockExecuterOptions(options, nil)
		executorOpts.Catalog = catalog
		executorOpts.Parser = templates.NewParser()

		workflowLoader, err := workflow.NewLoader(executorOpts)
		require.NoError(t, err)
		executorOpts.WorkflowLoader = workflowLoader

		loaderConfig := NewConfig(options, catalog, executorOpts)
		loaderConfig.MetadataIndex = metadataIndex
		store, err := New(loaderConfig)
		require.NoError(t, err)
		return store
	}

	// Fresh load: the metadata index starts empty, the template is parsed.
	fresh, err := newStore("loader-comma-fresh").LoadTemplatesWithTags([]string{templatePath}, nil)
	require.NoError(t, err)
	require.Len(t, fresh, 1)
	require.Equal(t, "comma-author-template", fresh[0].ID)

	// Cached load: a second store shares the populated metadata index.
	cached, err := newStore("loader-comma-cached").LoadTemplatesWithTags([]string{templatePath}, nil)
	require.NoError(t, err)
	require.Len(t, cached, 1)
	require.Equal(t, "comma-author-template", cached[0].ID)
}

// TestLoadTemplatesCountsRuntimeRegisteredVerifier loads a template signed by
// a signer that is registered after init. SignatureStats has no counter for
// that signer, so counting it with a bare map index panicked on a nil
// *atomic.Uint64.
func TestLoadTemplatesCountsRuntimeRegisteredVerifier(t *testing.T) {
	runtimeSigner, err := templatesigner.NewTemplateSignerFromFiles("../../templates/signer/testdata/ci.crt", "../../templates/signer/testdata/ci-private-key.pem")
	require.NoError(t, err)

	original := templatesigner.DefaultTemplateVerifiers
	t.Cleanup(func() { templatesigner.DefaultTemplateVerifiers = original })
	require.NoError(t, templatesigner.AddSignerToDefault(runtimeSigner))

	verifier := runtimeSigner.Identifier()
	// the counter survives between runs of this test in one process, so compare
	// with the count before the load instead of expecting a fresh counter
	before := templates.SignatureStatsSnapshot()[verifier]

	source := `id: runtime-signed-template

info:
  name: Runtime Signed Template
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: word
        words:
          - runtime-signed-template
`
	signature, err := runtimeSigner.Sign([]byte(source), &templates.Template{})
	require.NoError(t, err)
	templatePath := filepath.Join(t.TempDir(), "runtime-signed.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte(source+"\n"+signature), 0o600))

	var loaded []*templates.Template
	require.NotPanics(t, func() {
		loaded = loadSingleTemplateForTest(t, templatePath, "loader-runtime-verifier")
	})
	require.Len(t, loaded, 1)
	require.True(t, loaded[0].Verified)
	require.Equal(t, verifier, loaded[0].TemplateVerifier)
	require.Equal(t, before+1, templates.SignatureStatsSnapshot()[verifier], "the runtime verifier is counted")
}

// newWorkflowValidateStore builds a store in validation mode for the given
// workflow files, mirroring how the CLI passes -w.
func newWorkflowValidateStore(t *testing.T, executionID string, workflowPaths []string) (*Store, *bytes.Buffer) {
	t.Helper()

	return newValidateStoreFor(t, executionID, nil, workflowPaths)
}

const validateWorkflowBaseTemplate = `id: base-template

info:
  name: Base Template
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: word
        words:
          - "hello"
        name: hello-matcher
`

func writeValidateFile(t *testing.T, path, contents string) string {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
	return path
}

func writeValidateTaggedTemplate(t *testing.T, dir, tag string) string {
	t.Helper()
	contents := strings.Replace(validateWorkflowBaseTemplate, "  severity: info\n", "  severity: info\n  tags: "+tag+"\n", 1)
	return writeValidateFile(t, filepath.Join(dir, "tagged.yaml"), contents)
}

func setValidateTemplatesDirectory(t *testing.T, dir string) {
	t.Helper()
	cfg := config.DefaultConfig
	oldRoot := cfg.TemplatesDirectory
	t.Cleanup(func() { cfg.SetTemplatesDir(oldRoot) })
	cfg.SetTemplatesDir(dir)
}

// TestValidateTemplatesRejectsMissingMatcherSubtemplate covers a subtemplate
// nested under a matcher: the step's own subtemplates were validated, the
// matcher's were not, so a workflow that names a template that does not exist
// passed -validate.
func TestValidateTemplatesRejectsMissingMatcherSubtemplate(t *testing.T) {
	dir := t.TempDir()
	base := writeValidateFile(t, filepath.Join(dir, "base.yaml"), validateWorkflowBaseTemplate)
	missing := filepath.Join(dir, "does-not-exist.yaml")
	workflowPath := writeValidateFile(t, filepath.Join(dir, "matcher-subtemplate.yaml"), `id: matcher-subtemplate-workflow

info:
  name: Matcher Subtemplate Workflow
  author: pdteam
  severity: info

workflows:
  - template: `+base+`
    matchers:
      - name: hello-matcher
        subtemplates:
          - template: `+missing+`
`)

	store, output := newWorkflowValidateStore(t, "loader-validate-matcher-subtemplate", []string{workflowPath})
	require.Error(t, store.ValidateTemplates())
	require.Contains(t, output.String(), missing)
}

// TestValidateTemplatesRejectsMissingSubtemplateOfWorkflowPassedAsTemplate
// covers a workflow file handed to -t: the workflow branches were skipped for
// every template that has workflows, so the templates the workflow names were
// never resolved.
func TestValidateTemplatesRejectsMissingSubtemplateOfWorkflowPassedAsTemplate(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "does-not-exist.yaml")
	workflowPath := writeValidateFile(t, filepath.Join(dir, "subtemplate.yaml"), `id: subtemplate-workflow

info:
  name: Subtemplate Workflow
  author: pdteam
  severity: info

workflows:
  - template: `+missing+`
`)

	store, output := newValidateStore(t, "loader-validate-workflow-as-template", workflowPath)
	require.Error(t, store.ValidateTemplates())
	require.Contains(t, output.String(), missing)
}

// TestValidateTemplatesAcceptsWorkflowWithExistingTemplates is the positive
// control for the two cases above: a workflow whose step and matcher
// subtemplate both resolve is valid, whichever flag hands it over.
func TestValidateTemplatesAcceptsWorkflowWithExistingTemplates(t *testing.T) {
	dir := t.TempDir()
	base := writeValidateFile(t, filepath.Join(dir, "base.yaml"), validateWorkflowBaseTemplate)
	sub := writeValidateFile(t, filepath.Join(dir, "sub.yaml"), strings.ReplaceAll(validateWorkflowBaseTemplate, "base-template", "sub-template"))
	workflowPath := writeValidateFile(t, filepath.Join(dir, "valid.yaml"), `id: valid-workflow

info:
  name: Valid Workflow
  author: pdteam
  severity: info

workflows:
  - template: `+base+`
    subtemplates:
      - template: `+sub+`
    matchers:
      - name: hello-matcher
        subtemplates:
          - template: `+sub+`
`)

	t.Run("workflows-flag", func(t *testing.T) {
		store, output := newWorkflowValidateStore(t, "loader-validate-valid-workflow-w", []string{workflowPath})
		require.NoError(t, store.ValidateTemplates(), output.String())
	})

	t.Run("templates-flag", func(t *testing.T) {
		store, output := newValidateStore(t, "loader-validate-valid-workflow-t", workflowPath)
		require.NoError(t, store.ValidateTemplates(), output.String())
	})
}

// TestValidateTemplatesAcceptsTagsOnlyWorkflowStep covers a step that selects
// its templates by tag: it names no path, and an empty path resolved to the
// working directory, which was then walked and had to contain templates for
// validation to pass.
// A step with neither a template nor tags is rejected by the scan, so -validate
// rejects it too, whatever the working directory holds.
func TestValidateTemplatesRejectsWorkflowStepWithNeitherTemplateNorTags(t *testing.T) {
	workflowPath := writeValidateFile(t, filepath.Join(t.TempDir(), "empty-step.yaml"), `id: empty-step-workflow

info:
  name: Empty Step Workflow
  author: pdteam
  severity: info

workflows:
  - matchers:
      - name: never
`)

	t.Chdir(t.TempDir())

	store, output := newWorkflowValidateStore(t, "loader-validate-empty-step", []string{workflowPath})
	require.Error(t, store.ValidateTemplates(), output.String())
}

func TestValidateTemplatesAcceptsTagsOnlyWorkflowStep(t *testing.T) {
	templatesDir := t.TempDir()
	writeValidateTaggedTemplate(t, templatesDir, "probe-tag")
	setValidateTemplatesDirectory(t, templatesDir)

	workflowPath := writeValidateFile(t, filepath.Join(t.TempDir(), "tags-step.yaml"), `id: tags-step-workflow

info:
  name: Tags Step Workflow
  author: pdteam
  severity: info

workflows:
  - tags: probe-tag
`)

	// an empty working directory: the tag is resolved against the templates
	// directory rather than the working directory
	empty := t.TempDir()
	t.Chdir(empty)

	store, output := newWorkflowValidateStore(t, "loader-validate-tags-step", []string{workflowPath})
	require.NoError(t, store.ValidateTemplates(), output.String())
}

func TestValidateTemplatesRejectsTagsOnlyWorkflowStepMatchingNoTemplate(t *testing.T) {
	templatesDir := t.TempDir()
	writeValidateTaggedTemplate(t, templatesDir, "probe-tag")
	setValidateTemplatesDirectory(t, templatesDir)

	workflowPath := writeValidateFile(t, filepath.Join(t.TempDir(), "tags-step.yaml"), `id: tags-step-workflow

info:
  name: Tags Step Workflow
  author: pdteam
  severity: info

workflows:
  - tags: typo-tag
`)

	t.Run("workflows-flag", func(t *testing.T) {
		store, output := newWorkflowValidateStore(t, "loader-validate-unknown-tag-w", []string{workflowPath})
		require.Error(t, store.ValidateTemplates(), output.String())
		require.Contains(t, output.String(), "typo-tag")
	})

	t.Run("templates-flag", func(t *testing.T) {
		store, output := newValidateStore(t, "loader-validate-unknown-tag-t", workflowPath)
		require.Error(t, store.ValidateTemplates(), output.String())
		require.Contains(t, output.String(), "typo-tag")
	})
}

// TestValidateTemplatesRejectsEmptyWorkflowEntries covers a workflow file that
// carries an empty step, an empty matcher or an empty subtemplate. The scan
// cannot run any of them, so validation reports them instead of dereferencing
// them, whichever flag hands the workflow over.
func TestValidateTemplatesRejectsEmptyWorkflowEntries(t *testing.T) {
	dir := t.TempDir()
	base := writeValidateFile(t, filepath.Join(dir, "base.yaml"), validateWorkflowBaseTemplate)

	cases := map[string]string{
		"empty step": `workflows:
  -
`,
		"empty matcher": `workflows:
  - template: ` + base + `
    matchers:
      - null
`,
		"empty step with no template": `workflows:
  - matchers:
      - null
`,
		"empty subtemplate": `workflows:
  - template: ` + base + `
    subtemplates:
      - null
`,
	}

	for name, steps := range cases {
		t.Run(name, func(t *testing.T) {
			workflowPath := writeValidateFile(t, filepath.Join(t.TempDir(), "empty-entries.yaml"), `id: empty-entries-workflow

info:
  name: Empty Entries Workflow
  author: pdteam
  severity: info

`+steps)

			t.Run("workflows-flag", func(t *testing.T) {
				store, output := newWorkflowValidateStore(t, "loader-validate-empty-entries-w", []string{workflowPath})
				require.NotPanics(t, func() {
					require.Error(t, store.ValidateTemplates(), output.String())
				})
			})

			t.Run("templates-flag", func(t *testing.T) {
				store, output := newValidateStore(t, "loader-validate-empty-entries-t", workflowPath)
				require.NotPanics(t, func() {
					require.Error(t, store.ValidateTemplates(), output.String())
				})
			})
		})
	}
}

// newValidateStoreWithDomains builds a validation store with explicit RemoteTemplateDomainList entries.
func newValidateStoreWithDomains(t *testing.T, executionID string, templatePaths, workflowPaths, domains []string) (*Store, *bytes.Buffer) {
	t.Helper()

	options := testutils.DefaultOptions.Copy()
	var output bytes.Buffer
	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetWriter(&utils.CaptureWriter{Buffer: &output})
	logger.SetMaxLevel(levels.LevelDebug)
	options.Logger = logger
	options.ExecutionId = executionID
	options.Templates = templatePaths
	options.Workflows = workflowPaths
	options.Validate = true
	options.TemplateLoadingConcurrency = 1
	options.RemoteTemplateDomainList = append([]string(nil), domains...)
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	cat := disk.NewCatalog("")
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Catalog = cat
	parser := templates.NewParser()
	parser.ShouldValidate = true
	executerOpts.Parser = parser
	executerOpts.Logger = options.Logger

	workflowLoader, err := workflow.NewLoader(executerOpts)
	require.NoError(t, err)
	executerOpts.WorkflowLoader = workflowLoader

	store, err := New(NewConfig(options, cat, executerOpts))
	require.NoError(t, err)
	return store, &output
}

// TestValidateTemplatesAcceptsWorkflowStepNamingATemplateByURL covers a step
// that names its template by URL when its scheme is http(s) and its host is
// allowlisted (built-in trusted domain or configured RemoteTemplateDomainList).
func TestValidateTemplatesAcceptsWorkflowStepNamingATemplateByURL(t *testing.T) {
	cases := []struct {
		name         string
		stepTemplate string
		domains      []string
	}{
		{"trusted-lowercase-scheme", "https://cloud.projectdiscovery.io/templates/base.yaml", nil},
		{"trusted-uppercase-scheme", "HTTPS://cloud.projectdiscovery.io/templates/base.yaml", nil},
		{"configured-allowlist", "https://example.com/templates/base.yaml", []string{"example.com"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			workflowPath := writeValidateFile(t, filepath.Join(t.TempDir(), "url-step.yaml"), `id: url-step-workflow

info:
  name: URL Step Workflow
  author: pdteam
  severity: info

workflows:
  - template: `+tc.stepTemplate+`
`)

			t.Run("workflows-flag", func(t *testing.T) {
				store, output := newValidateStoreWithDomains(t, "loader-validate-url-step-w-"+tc.name, nil, []string{workflowPath}, tc.domains)
				require.NoError(t, store.ValidateTemplates(), output.String())
			})

			t.Run("templates-flag", func(t *testing.T) {
				store, output := newValidateStoreWithDomains(t, "loader-validate-url-step-t-"+tc.name, []string{workflowPath}, nil, tc.domains)
				require.NoError(t, store.ValidateTemplates(), output.String())
			})
		})
	}
}

func TestValidateTemplatesRejectsWorkflowStepURLOutsideAllowlist(t *testing.T) {
	base := writeValidateFile(t, filepath.Join(t.TempDir(), "base.yaml"), validateWorkflowBaseTemplate)
	cases := []struct {
		name         string
		stepTemplate string
		domains      []string
	}{
		{"unlisted-https-host", "https://attacker.example/step.yaml", nil},
		{"unsupported-ftp-scheme", "ftp://example.com/step.yaml", []string{"example.com"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rootStepWF := writeValidateFile(t, filepath.Join(t.TempDir(), "root-url-step.yaml"), `id: root-disallowed-url

info:
  name: Root Disallowed URL
  author: pdteam
  severity: info

workflows:
  - template: `+tc.stepTemplate+`
`)
			subStepWF := writeValidateFile(t, filepath.Join(t.TempDir(), "sub-url-step.yaml"), `id: sub-disallowed-url

info:
  name: Subtemplate Disallowed URL
  author: pdteam
  severity: info

workflows:
  - template: `+base+`
    subtemplates:
      - template: `+tc.stepTemplate+`
`)
			t.Run("root-workflows-flag", func(t *testing.T) {
				store, output := newValidateStoreWithDomains(t, "loader-reject-url-w-"+tc.name, nil, []string{rootStepWF}, tc.domains)
				require.Error(t, store.ValidateTemplates(), output.String())
			})
			t.Run("root-templates-flag", func(t *testing.T) {
				store, output := newValidateStoreWithDomains(t, "loader-reject-url-t-"+tc.name, []string{rootStepWF}, nil, tc.domains)
				require.Error(t, store.ValidateTemplates(), output.String())
			})
			t.Run("subtemplate", func(t *testing.T) {
				store, output := newValidateStoreWithDomains(t, "loader-reject-suburl-"+tc.name, nil, []string{subStepWF}, tc.domains)
				require.Error(t, store.ValidateTemplates(), output.String())
			})
		})
	}
}

func TestValidateTemplatesRejectsWorkflowStepNamingURLWithoutTemplateExtension(t *testing.T) {
	stepTemplate := "https://example.com/templates/base"
	workflowPath := writeValidateFile(t, filepath.Join(t.TempDir(), "url-step.yaml"), `id: url-step-workflow

info:
  name: URL Step Workflow
  author: pdteam
  severity: info

workflows:
  - template: `+stepTemplate+`
`)

	t.Run("workflows-flag", func(t *testing.T) {
		store, output := newWorkflowValidateStore(t, "loader-validate-url-no-ext-w", []string{workflowPath})
		require.Error(t, store.ValidateTemplates(), output.String())
		require.Contains(t, output.String(), stepTemplate)
	})

	t.Run("templates-flag", func(t *testing.T) {
		store, output := newValidateStore(t, "loader-validate-url-no-ext-t", workflowPath)
		require.Error(t, store.ValidateTemplates(), output.String())
		require.Contains(t, output.String(), stepTemplate)
	})
}

// TestWorkflowContainsProtocolSkipsEmptyEntries covers a workflow that carries
// an empty step, an empty matcher or an empty subtemplate: a scan asked whether
// the workflow uses HTTP dereferenced them and panicked.
func TestWorkflowContainsProtocolSkipsEmptyEntries(t *testing.T) {
	emptyEntries := []*workflows.WorkflowTemplate{
		nil,
		{Matchers: []*workflows.Matcher{nil}},
		{Subtemplates: []*workflows.WorkflowTemplate{nil}},
		{Matchers: []*workflows.Matcher{{Subtemplates: []*workflows.WorkflowTemplate{nil}}}},
		{Subtemplates: []*workflows.WorkflowTemplate{{Matchers: []*workflows.Matcher{nil}}}},
	}
	require.NotPanics(t, func() {
		require.False(t, workflowContainsProtocol(emptyEntries))
	})

	httpWorkflow := []*workflows.WorkflowTemplate{
		nil,
		{Matchers: []*workflows.Matcher{nil}, Subtemplates: []*workflows.WorkflowTemplate{nil}},
		{Executers: []*workflows.ProtocolExecuterPair{{TemplateType: templateTypes.HTTPProtocol}}},
	}
	require.NotPanics(t, func() {
		require.True(t, workflowContainsProtocol(httpWorkflow))
	})

	tpl := &templates.Template{
		Workflow: workflows.Workflow{
			Workflows: []*workflows.WorkflowTemplate{{Template: "raw.yaml"}},
		},
		CompiledWorkflow: &workflows.Workflow{
			Workflows: httpWorkflow,
		},
	}
	store := &Store{workflows: []*templates.Template{tpl}}
	require.True(t, IsHTTPBasedProtocolUsed(store))

	directChildHTTP := []*workflows.WorkflowTemplate{
		{
			Executers: []*workflows.ProtocolExecuterPair{{TemplateType: templateTypes.DNSProtocol}},
			Subtemplates: []*workflows.WorkflowTemplate{
				nil,
				{Executers: []*workflows.ProtocolExecuterPair{{TemplateType: templateTypes.HTTPProtocol}}},
			},
		},
	}
	require.True(t, workflowContainsProtocol(directChildHTTP))

	directChildMatcherHTTP := []*workflows.WorkflowTemplate{
		{
			Executers: []*workflows.ProtocolExecuterPair{{TemplateType: templateTypes.DNSProtocol}},
			Subtemplates: []*workflows.WorkflowTemplate{
				{
					Executers: []*workflows.ProtocolExecuterPair{{TemplateType: templateTypes.DNSProtocol}},
					Matchers: []*workflows.Matcher{
						nil,
						{
							Subtemplates: []*workflows.WorkflowTemplate{
								{Executers: []*workflows.ProtocolExecuterPair{{TemplateType: templateTypes.HTTPProtocol}}},
							},
						},
					},
				},
			},
		},
	}
	require.True(t, workflowContainsProtocol(directChildMatcherHTTP))
}

// TestValidateTemplatesAcceptsStepWithTagsAndUnusedTemplatePath covers a step
// that carries both tags and a template path. The scan runs the templates the
// tags select and never resolves the path, so validation does not resolve it
// either.
func TestValidateTemplatesAcceptsStepWithTagsAndUnusedTemplatePath(t *testing.T) {
	templatesDir := t.TempDir()
	writeValidateTaggedTemplate(t, templatesDir, "probe-tag")
	setValidateTemplatesDirectory(t, templatesDir)

	dir := t.TempDir()
	missing := filepath.Join(dir, "does-not-exist.yaml")
	workflowPath := writeValidateFile(t, filepath.Join(dir, "tags-and-path.yaml"), `id: tags-and-path-workflow

info:
  name: Tags And Path Workflow
  author: pdteam
  severity: info

workflows:
  - tags: probe-tag
    template: `+missing+`
`)

	t.Run("workflows-flag", func(t *testing.T) {
		store, output := newWorkflowValidateStore(t, "loader-validate-tags-and-path-w", []string{workflowPath})
		require.NoError(t, store.ValidateTemplates(), output.String())
	})

	t.Run("templates-flag", func(t *testing.T) {
		store, output := newValidateStore(t, "loader-validate-tags-and-path-t", workflowPath)
		require.NoError(t, store.ValidateTemplates(), output.String())
	})
}
func newMetadataListStore(t *testing.T, executionID string, templatePaths []string) *Store {
	t.Helper()

	var output bytes.Buffer
	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetWriter(&utils.CaptureWriter{Buffer: &output})
	logger.SetMaxLevel(levels.LevelDebug)

	options := testutils.DefaultOptions.Copy()
	options.Logger = logger
	options.ExecutionId = executionID
	options.Templates = templatePaths
	options.TemplateList = true
	catalog := disk.NewCatalog("")
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Catalog = catalog
	executerOpts.Parser = templates.NewParser()
	executerOpts.Logger = logger

	store, err := New(NewConfig(options, catalog, executerOpts))
	require.NoError(t, err)
	return store
}

const duplicateIDTemplate = `id: %s

info:
  name: %s
  author: pdteam
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}"
`

func loadedTemplatePaths(store *Store) []string {
	return pathsOf(store.Templates())
}

// TestLoadTemplatesOnlyMetadataListsTemplatesInPathOrder covers which file is
// kept when two files share a template ID: the first in path order wins, so the
// kept file no longer depends on map iteration order. The -tl listing itself was
// already in path order, because the runner sorts what it prints.
func TestLoadTemplatesOnlyMetadataListsTemplatesInPathOrder(t *testing.T) {
	dir := t.TempDir()
	var written []string
	for _, name := range []string{"zeta", "alpha", "mike", "bravo", "yankee", "charlie"} {
		written = append(written, writeValidateFile(t, filepath.Join(dir, name+".yaml"),
			fmt.Sprintf(duplicateIDTemplate, name+"-template", name)))
	}
	slices.Sort(written)

	var first []string
	for run := range 3 {
		store := newMetadataListStore(t, fmt.Sprintf("loader-list-order-%d", run), []string{dir})
		require.NoError(t, store.LoadTemplatesOnlyMetadata())

		got := loadedTemplatePaths(store)
		require.Equal(t, written, got, "run %d did not list the templates in path order", run)
		if run == 0 {
			first = got
		} else {
			require.Equal(t, first, got, "run %d listed the templates in a different order", run)
		}
	}
}

// TestLoadTemplatesOnlyMetadataKeepsFirstDuplicateIDByPath covers the same
// listing path with two files sharing one template ID: the file that survived
// was whichever the map yielded first.
func TestLoadTemplatesOnlyMetadataKeepsFirstDuplicateIDByPath(t *testing.T) {
	dir := t.TempDir()
	first := writeValidateFile(t, filepath.Join(dir, "a-shared.yaml"),
		fmt.Sprintf(duplicateIDTemplate, "shared-template", "first"))
	writeValidateFile(t, filepath.Join(dir, "b-shared.yaml"),
		fmt.Sprintf(duplicateIDTemplate, "shared-template", "second"))

	for run := range 5 {
		store := newMetadataListStore(t, fmt.Sprintf("loader-list-duplicate-%d", run), []string{dir})
		require.NoError(t, store.LoadTemplatesOnlyMetadata())

		require.Len(t, store.Templates(), 1)
		require.Equal(t, first, store.Templates()[0].Path, "run %d kept the other file with the same template ID", run)
	}
}

// TestLoadTemplatesWithTagsKeepsFirstDuplicateIDByPath is the same contract for
// a scan load: the retained file of two that share an ID is the first in path
// order, not whichever goroutine finished first.
func TestLoadTemplatesWithTagsKeepsFirstDuplicateIDByPath(t *testing.T) {
	dir := t.TempDir()
	first := writeValidateFile(t, filepath.Join(dir, "a-shared.yaml"),
		fmt.Sprintf(duplicateIDTemplate, "shared-scan-template", "first"))
	writeValidateFile(t, filepath.Join(dir, "b-shared.yaml"),
		fmt.Sprintf(duplicateIDTemplate, "shared-scan-template", "second"))
	distinct := writeValidateFile(t, filepath.Join(dir, "c-distinct.yaml"),
		fmt.Sprintf(duplicateIDTemplate, "distinct-scan-template", "distinct"))

	for run := range 5 {
		store, _ := newValidateStore(t, fmt.Sprintf("loader-scan-duplicate-%d", run), dir)
		store.config.ExecutorOptions.Options.Validate = false
		loaded, err := store.LoadTemplates([]string{dir})
		require.NoError(t, err)

		require.Equal(t, []string{first, distinct}, pathsOf(loaded), "run %d", run)
	}
}

// TestLoadTemplatesWithTagsKeepsFirstDuplicateIDByPathOnCachedLoad loads the
// same duplicate paths twice through one parser. Compiled cache hits used to
// lose the template path, so the second load sorted empty paths and kept the
// arrival order instead of the first path.
func TestLoadTemplatesWithTagsKeepsFirstDuplicateIDByPathOnCachedLoad(t *testing.T) {
	dir := t.TempDir()
	first := writeValidateFile(t, filepath.Join(dir, "a-shared.yaml"),
		fmt.Sprintf(duplicateIDTemplate, "shared-cached-template", "first"))
	second := writeValidateFile(t, filepath.Join(dir, "b-shared.yaml"),
		fmt.Sprintf(duplicateIDTemplate, "shared-cached-template", "second"))

	store, _ := newValidateStore(t, "loader-scan-cached-duplicate", dir)
	store.config.ExecutorOptions.Options.Validate = false

	for run := range 2 {
		loaded, err := store.LoadTemplates([]string{second, first})
		require.NoError(t, err)
		require.Equal(t, []string{first}, pathsOf(loaded), "run %d", run)
	}
}

func pathsOf(loaded []*templates.Template) []string {
	paths := make([]string, 0, len(loaded))
	for _, template := range loaded {
		paths = append(paths, template.Path)
	}
	return paths
}

// TestValidateTemplatesRejectsTaggedStepWhoseChildrenAreFiltered covers a step
// that selects its templates by tag and names a child the filters drop. The
// child runs whatever the parent's tags select, so the parent is selected by
// exclusion only when a child actually loads; with every child filtered out the
// step loads nothing and validation has to say so.
func TestValidateTemplatesRejectsTaggedStepWhoseChildrenAreFiltered(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NUCLEI_TEMPLATES_DIR", dir)
	config.DefaultConfig.TemplatesDirectory = dir
	childPath := filepath.Join(dir, "child.yaml")
	require.NoError(t, os.WriteFile(childPath, []byte(`id: filtered-child

info:
  name: Filtered Child
  author: pdteam
  severity: info
  tags: flowtag

http:
  - method: GET
    path:
      - "{{BaseURL}}"
`), 0o600))

	workflowPath := filepath.Join(dir, "step.yaml")
	workflowYAML := fmt.Sprintf(`id: filtered-step

info:
  name: Filtered Step
  author: pdteam
  severity: info

workflows:
  - tags: flowtag
    subtemplates:
      - template: %q
`, childPath)
	require.NoError(t, os.WriteFile(workflowPath, []byte(workflowYAML), 0o600))

	options := testutils.DefaultOptions.Copy()
	var output bytes.Buffer
	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetWriter(&utils.CaptureWriter{Buffer: &output})
	logger.SetMaxLevel(levels.LevelDebug)
	options.Logger = logger
	options.ExecutionId = "loader-filtered-children"
	options.Templates = []string{dir}
	options.Workflows = []string{workflowPath}
	options.Validate = true
	options.Severities = severity.Severities{severity.High}
	options.TemplateLoadingConcurrency = 1
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	catalog := disk.NewCatalog("")
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Catalog = catalog
	parser := templates.NewParser()
	parser.ShouldValidate = true
	executerOpts.Parser = parser
	executerOpts.Logger = options.Logger

	workflowLoader, err := workflow.NewLoader(executerOpts)
	require.NoError(t, err)
	executerOpts.WorkflowLoader = workflowLoader

	store, err := New(NewConfig(options, catalog, executerOpts))
	require.NoError(t, err)

	require.Error(t, store.ValidateTemplates())
	require.Contains(t, output.String(), "matched no templates")
}

// validateWorkflowFixture runs -validate over a templates directory and one
// workflow in it, with the severities given, and returns the log the run wrote
// and the verdict.
func validateWorkflowFixture(t *testing.T, files map[string]string, workflowName string, severities severity.Severities) (string, error) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("NUCLEI_TEMPLATES_DIR", dir)
	config.DefaultConfig.TemplatesDirectory = dir
	for name, body := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600))
	}
	workflowPath := filepath.Join(dir, workflowName)

	options := testutils.DefaultOptions.Copy()
	var output bytes.Buffer
	logger := &gologger.Logger{}
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetWriter(&utils.CaptureWriter{Buffer: &output})
	logger.SetMaxLevel(levels.LevelDebug)
	options.Logger = logger
	options.ExecutionId = "loader-nested-steps"
	options.Templates = []string{dir}
	options.Workflows = []string{workflowPath}
	options.Validate = true
	options.Severities = severities
	options.TemplateLoadingConcurrency = 1
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })

	catalog := disk.NewCatalog("")
	executerOpts := testutils.NewMockExecuterOptions(options, nil)
	executerOpts.Catalog = catalog
	parser := templates.NewParser()
	parser.ShouldValidate = true
	executerOpts.Parser = parser
	executerOpts.Logger = options.Logger

	workflowLoader, err := workflow.NewLoader(executerOpts)
	require.NoError(t, err)
	executerOpts.WorkflowLoader = workflowLoader

	store, err := New(NewConfig(options, catalog, executerOpts))
	require.NoError(t, err)

	verdict := store.ValidateTemplates()

	return output.String(), verdict
}

const infoTemplateYAML = `id: info-template

info:
  name: Info Template
  author: pdteam
  severity: info
  tags: infotag

http:
  - method: GET
    path:
      - "{{BaseURL}}"
`

const highTemplateYAML = `id: high-template

info:
  name: High Template
  author: pdteam
  severity: high
  tags: hightag

http:
  - method: GET
    path:
      - "{{BaseURL}}"
`

// TestValidateTemplatesAcceptsNestedStepWhoseTagsAreFiltered covers a nested
// step whose tags select only templates the filters drop. Compilation runs the
// workflow's own step and loses only that step's children, which it reports as
// a warning, so validation accepts the workflow instead of failing one the scan
// would run.
func TestValidateTemplatesAcceptsNestedStepWhoseTagsAreFiltered(t *testing.T) {
	log, err := validateWorkflowFixture(t, map[string]string{
		"info.yaml": infoTemplateYAML,
		"high.yaml": highTemplateYAML,
		"nested.yaml": `id: nested-steps

info:
  name: Nested Steps
  author: pdteam
  severity: info

workflows:
  - tags: hightag
    subtemplates:
      - tags: infotag
        subtemplates:
          - tags: infotag
`,
	}, "nested.yaml", severity.Severities{severity.High})

	require.NoError(t, err)
	require.Contains(t, log, "Workflow step tags infotag matched no templates")
}

// TestValidateTemplatesGivesAChildTheModeItsOwnChildrenGive covers a step whose
// tags the filters drop and whose child loads. Compilation gives the child the
// exclusion-only mode because its own child loaded, and the parent gets it from
// the child, so validation has to resolve the child the same way.
func TestValidateTemplatesGivesAChildTheModeItsOwnChildrenGive(t *testing.T) {
	_, err := validateWorkflowFixture(t, map[string]string{
		"info.yaml": infoTemplateYAML,
		"high.yaml": highTemplateYAML,
		"chained.yaml": `id: chained-steps

info:
  name: Chained Steps
  author: pdteam
  severity: info

workflows:
  - tags: infotag
    subtemplates:
      - tags: infotag
        subtemplates:
          - tags: hightag
`,
	}, "chained.yaml", severity.Severities{severity.High})

	require.NoError(t, err)
}

// TestCacheValidatedMetadataSkipsATemplateWithIncludes covers the metadata index:
// it is keyed on the template file's modification time and size, and the metadata
// of a template with includes describes content the file does not hold. Storing it
// would keep the old tags after the included file changed, and a tag filter would
// skip the template before it is parsed again.
func TestCacheValidatedMetadataSkipsATemplateWithIncludes(t *testing.T) {
	templatePath := filepath.Join(t.TempDir(), "included.yaml")
	require.NoError(t, os.WriteFile(templatePath, []byte("id: included"), 0o600))

	metadataIndex, err := metadataindex.NewIndex(t.TempDir())
	require.NoError(t, err)
	store := &Store{
		config:        &Config{ExecutorOptions: &protocols.ExecutorOptions{Parser: templates.NewParser()}},
		metadataIndex: metadataIndex,
	}

	store.cacheValidatedMetadata(templatePath, &templates.Template{ID: "included", ExpandedIncludes: true}, nil, stampTemplateFile(templatePath))
	_, found := metadataIndex.Get(templatePath)
	require.False(t, found, "a template with includes was stored in the metadata index")

	store.cacheValidatedMetadata(templatePath, &templates.Template{ID: "included"}, nil, stampTemplateFile(templatePath))
	_, found = metadataIndex.Get(templatePath)
	require.True(t, found, "a template without includes is still stored")
}

// TestValidateTemplatesResolvesStepAgainstItsWorkflow covers a step that names
// its template relative to the workflow file: the scan loads it from the
// workflow's directory, so validation accepts it too, and still rejects a
// relative step that exists nowhere.
func TestValidateTemplatesResolvesStepAgainstItsWorkflow(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "tpl"), 0o700))
	writeValidateFile(t, filepath.Join(dir, "tpl", "leaf.yaml"), validateWorkflowBaseTemplate)
	workflow := func(step string) string {
		return `id: relative-step-workflow

info:
  name: Relative Step Workflow
  author: pdteam
  severity: info

workflows:
  - template: ` + step + `
`
	}
	valid := writeValidateFile(t, filepath.Join(dir, "valid.yaml"), workflow("tpl/leaf.yaml"))
	invalid := writeValidateFile(t, filepath.Join(dir, "invalid.yaml"), workflow("tpl/missing.yaml"))

	store, _ := newWorkflowValidateStore(t, "loader-validate-relative-step", []string{valid})
	require.NoError(t, store.ValidateTemplates())

	store, output := newWorkflowValidateStore(t, "loader-validate-relative-step-missing", []string{invalid})
	require.Error(t, store.ValidateTemplates())
	require.Contains(t, output.String(), "tpl/missing.yaml")
}
