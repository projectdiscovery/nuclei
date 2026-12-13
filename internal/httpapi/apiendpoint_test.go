package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/js/compiler"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestConcurrentSettingsRequestsDoNotRace(t *testing.T) {
	orig := compiler.GetPoolingJsVmConcurrency()
	defer compiler.SetPoolingJsVmConcurrency(orig)

	srv := New("", &types.Options{BulkSize: 25, TemplateThreads: 25, RateLimit: 150})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				put := httptest.NewRecorder()
				srv.handleConcurrency(put, httptest.NewRequest(http.MethodPut, "/api/concurrency",
					strings.NewReader(`{"bulk_size":30,"threads":31,"rate_limit":200,"rate_limit_duration":"2s","payload_concurrency":5,"probe_concurrency":6,"javascript_concurrency":120}`)))
				require.Equal(t, http.StatusOK, put.Code)
				get := httptest.NewRecorder()
				srv.handleConcurrency(get, httptest.NewRequest(http.MethodGet, "/api/concurrency", nil))
				require.Equal(t, http.StatusOK, get.Code)
			}
		}()
	}
	wg.Wait()
}

func TestUpdateSettingsRejectsOversizedBody(t *testing.T) {
	srv := New("", &types.Options{})
	rec := httptest.NewRecorder()
	body := `{"bulk_size":1,"pad":"` + strings.Repeat("a", 2<<20) + `"}`
	srv.handleConcurrency(rec, httptest.NewRequest(http.MethodPut, "/api/concurrency", strings.NewReader(body)))
	require.Equal(t, http.StatusBadRequest, rec.Code)
}
