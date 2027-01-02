package mongo

import (
	"context"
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
