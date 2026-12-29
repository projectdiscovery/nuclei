//go:build stats

package events

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
)

var _ ScanEventWorker = &ScanStatsWorker{}

// defaultWorker is nil until a scan initializes it: a worker that failed to
// initialize has no mutex and no encoder, and the nil checks below are what
// keeps a scan that cannot record its stats scanning.
var defaultWorker *ScanStatsWorker

// ScanStatsWorker is a worker for scanning stats
// This tracks basic stats in jsonlines format
// in given directory or a default directory with name stats_{timestamp} in the current directory
type ScanStatsWorker struct {
	config    *ScanConfig
	m         *sync.Mutex
	directory string
	file      *os.File
	enc       json.Encoder
	// err is the first write error. A scan whose stats cannot be written keeps
	// scanning: the stats are a diagnostic, not a result.
	err error
}

// InitWithConfig initializes the scan stats worker in statsDirectory, or in the
// current directory when it is empty. It returns what went wrong instead of
// panicking: a scan that cannot record its stats still scans.
func InitWithConfig(config *ScanConfig, statsDirectory string) error {
	base := statsDirectory
	if base == "" {
		base = "."
	}
	currentTime := time.Now().Format("20060102150405")
	directory := filepath.Join(base, fmt.Sprintf("nuclei-stats-%s", currentTime))
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create stats directory: %w", err)
	}
	// save the config to the directory
	bin, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return fmt.Errorf("encode stats config: %w", err)
	}
	if err := os.WriteFile(filepath.Join(directory, ConfigFile), bin, 0o600); err != nil {
		return fmt.Errorf("write stats config: %w", err)
	}
	worker := &ScanStatsWorker{config: config, m: &sync.Mutex{}, directory: directory}
	if err := worker.initEventsFile(); err != nil {
		return err
	}
	defaultWorker = worker

	return nil
}

// initEventsFile initializes the events file for the worker
func (s *ScanStatsWorker) initEventsFile() error {
	f, err := os.OpenFile(filepath.Join(s.directory, EventsFile), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create stats events file: %w", err)
	}
	s.file = f
	s.enc = json.NewEncoder(f)
	return nil
}

// AddScanEvent adds a scan event to the worker
func (s *ScanStatsWorker) AddScanEvent(event ScanEvent) {
	s.m.Lock()
	defer s.m.Unlock()

	if s.err != nil {
		return
	}
	if err := s.enc.Encode(event); err != nil {
		s.err = err
	}
}

// AddScanEvent adds a scan event to the worker
func AddScanEvent(event ScanEvent) {
	if defaultWorker == nil {
		return
	}
	defaultWorker.AddScanEvent(event)
}

// Close closes the events file and reports the first write error. The stats
// are a diagnostic, so a scan that cannot write them keeps scanning; the error
// still comes back here so the scan can say its events file stopped taking
// writes instead of dropping them silently.
func (s *ScanStatsWorker) Close() error {
	s.m.Lock()
	defer s.m.Unlock()

	if s.file != nil {
		if err := s.file.Close(); err != nil && s.err == nil {
			s.err = fmt.Errorf("close stats events file: %w", err)
		}
		s.file = nil
	}

	return s.err
}

// Close closes the worker's file and reports the first write error.
func Close() error {
	if defaultWorker == nil {
		return nil
	}

	return defaultWorker.Close()
}
