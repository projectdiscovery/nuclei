package runner

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/stretchr/testify/require"
)

type uploadOutcome struct {
	ids               []string
	uploaded, skipped int
	err               error
}

// runUpload fails the test instead of hanging when the loop never ends.
func runUpload(t *testing.T, input string, write func(*output.ResultEvent) error) uploadOutcome {
	t.Helper()
	var out uploadOutcome
	collect := func(e *output.ResultEvent) error {
		if write != nil {
			if err := write(e); err != nil {
				return err
			}
		}
		out.ids = append(out.ids, e.TemplateID)
		return nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		out.uploaded, out.skipped, out.err = uploadJSONLResults(strings.NewReader(input), gologger.DefaultLogger, collect)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("uploadJSONLResults did not return")
	}
	return out
}

func TestUploadJSONLResults(t *testing.T) {
	t.Run("malformed line in the middle is skipped", func(t *testing.T) {
		out := runUpload(t, `{"template-id":"a"}`+"\nnot json\n"+`{"template-id":"b"}`+"\n", nil)
		require.NoError(t, out.err)
		require.Equal(t, []string{"a", "b"}, out.ids)
		require.Equal(t, 2, out.uploaded)
		require.Equal(t, 1, out.skipped)
	})
	t.Run("blank lines and CRLF", func(t *testing.T) {
		out := runUpload(t, "\r\n"+`{"template-id":"a"}`+"\r\n\r\n"+`{"template-id":"b"}`+"\r\n\n", nil)
		require.Equal(t, []string{"a", "b"}, out.ids)
		require.Zero(t, out.skipped)
	})
	t.Run("last line without newline", func(t *testing.T) {
		out := runUpload(t, `{"template-id":"a"}`+"\n"+`{"template-id":"b"}`, nil)
		require.Equal(t, []string{"a", "b"}, out.ids)
	})
	t.Run("truncated final line", func(t *testing.T) {
		out := runUpload(t, `{"template-id":"a"}`+"\n"+`{"template-id":"b","ho`, nil)
		require.Equal(t, []string{"a"}, out.ids)
		require.Equal(t, 1, out.skipped)
	})
	t.Run("line over one megabyte", func(t *testing.T) {
		big := `{"template-id":"big","response":"` + strings.Repeat("x", 2<<20) + `"}`
		out := runUpload(t, big+"\n"+`{"template-id":"after"}`+"\n", nil)
		require.Equal(t, []string{"big", "after"}, out.ids)
	})
	t.Run("rejected upload is skipped and counted", func(t *testing.T) {
		out := runUpload(t, `{"template-id":"a"}`+"\n"+`{"template-id":"b"}`+"\n", func(e *output.ResultEvent) error {
			if e.TemplateID == "a" {
				return errors.New("rejected")
			}
			return nil
		})
		require.Equal(t, []string{"b"}, out.ids)
		require.Equal(t, 1, out.uploaded)
		require.Equal(t, 1, out.skipped)
	})
	t.Run("empty input", func(t *testing.T) {
		out := runUpload(t, "", nil)
		require.NoError(t, out.err)
		require.Zero(t, out.uploaded)
	})
}
