package network

import (
	"net"
	"testing"
	"time"

	"github.com/projectdiscovery/utils/reader"
	"github.com/stretchr/testify/require"
)

// A step that asks for n bytes of a prompt means n bytes. A server that writes
// the prompt in two segments must not leave the step with the first half: the
// next step matches against what this one read.
func TestReadExactlyWaitsForTheWholePrompt(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	go func() {
		_, _ = server.Write([]byte("220-"))
		time.Sleep(50 * time.Millisecond)
		_, _ = server.Write([]byte("ready\r\n"))
	}()

	got, err := readExactly(client, 11, 2*time.Second)
	require.NoError(t, err)
	require.Equal(t, "220-ready\r\n", string(got),
		"a step that asks for 11 bytes has to get all 11, not the first segment")
}

// The size comes from the template, so it is bounded: a step that asks for more
// than the reader package allows gets its error instead of a buffer that size.
func TestReadExactlyRejectsAReadAboveTheReaderLimit(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	_, err := readExactly(client, reader.MaxReadSize+1, time.Second)
	require.ErrorIs(t, err, reader.ErrTooLarge)
}
