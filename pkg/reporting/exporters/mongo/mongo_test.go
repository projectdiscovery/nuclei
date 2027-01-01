package mongo

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/mongo"
	mongooptions "go.mongodb.org/mongo-driver/mongo/options"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
)

// unreachableExporter returns an exporter whose server cannot be reached, so
// every insert fails quickly.
func unreachableExporter(t *testing.T) *Exporter {
	t.Helper()

	client, err := mongo.Connect(context.Background(), mongooptions.Client().
		ApplyURI("mongodb://127.0.0.1:1/nuclei").
		SetServerSelectionTimeout(200*time.Millisecond))
	require.NoError(t, err)

	return &Exporter{
		mutex:      &sync.Mutex{},
		options:    &Options{BatchSize: 1},
		connection: client,
		collection: client.Database("nuclei").Collection("results"),
	}
}

// A failed insert has to come back as an error. It used to be a fatal log,
// which exits the process: the scan stopped and nothing else was flushed.
func TestWriteRowsReturnsInsertError(t *testing.T) {
	exporter := unreachableExporter(t)
	exporter.rows = []output.ResultEvent{{TemplateID: "a"}, {TemplateID: "b"}}

	require.Error(t, exporter.WriteRows())
	require.Len(t, exporter.rows, 2, "rows that were not written must stay queued")
}

func TestExportReturnsInsertErrorWhenBatchIsFull(t *testing.T) {
	exporter := unreachableExporter(t)

	require.Error(t, exporter.Export(&output.ResultEvent{TemplateID: "a"}))
}

func TestCloseReturnsWriteError(t *testing.T) {
	exporter := unreachableExporter(t)
	exporter.options.BatchSize = 0
	require.NoError(t, exporter.Export(&output.ResultEvent{TemplateID: "a"}))

	require.Error(t, exporter.Close())
}

func TestNewInvalidURIDoesNotLeakCredentials(t *testing.T) {
	t.Setenv("MONGO_CONNECTION_STRING", "")

	const secret = "super-secret-mongo-pass"
	_, err := New(&Options{
		ConnectionString: "mongodb://admin:" + secret + "@127.0.0.1:27017/nuclei\n",
		CollectionName:   "results",
	})
	require.Error(t, err)
	require.NotContains(t, err.Error(), secret)
	require.NotContains(t, err.Error(), "admin")
}

func TestNewMissingDatabaseDoesNotConnect(t *testing.T) {
	t.Setenv("MONGO_CONNECTION_STRING", "")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	tcpLn, ok := ln.(*net.TCPListener)
	require.True(t, ok, "expected *net.TCPListener")
	require.NoError(t, tcpLn.SetDeadline(time.Now().Add(200*time.Millisecond)))

	done := make(chan struct{})
	var accepted bool
	var acceptErr error
	go func() {
		defer close(done)
		conn, err := tcpLn.Accept()
		if err == nil {
			accepted = true
			_ = conn.Close()
			return
		}
		acceptErr = err
	}()

	_, err = New(&Options{
		ConnectionString: "mongodb://" + tcpLn.Addr().String() + "/",
		CollectionName:   "results",
	})
	require.EqualError(t, err, "error getting database name from connection string")

	<-done
	require.False(t, accepted, "must not connect before validating database name")
	var netErr net.Error
	require.ErrorAs(t, acceptErr, &netErr)
	require.True(t, netErr.Timeout(), "expected accept timeout, got %v", acceptErr)
}
