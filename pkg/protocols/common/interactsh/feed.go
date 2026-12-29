package interactsh

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/interactsh/pkg/client"
	"github.com/projectdiscovery/interactsh/pkg/settings"
	interactshTypes "github.com/projectdiscovery/interactsh/pkg/types"
	"github.com/projectdiscovery/utils/errkit"
)

// oastSource is where interaction URLs come from and where their interactions
// arrive: a registration nuclei makes with an interactsh server, or a feed of
// a registration another program owns.
type oastSource interface {
	URL() string
	StartPolling(duration time.Duration, callback client.InteractionCallback) error
	StopPolling() error
	Close() error
}

var _ oastSource = (*client.Client)(nil)

// idAlphabet is xid's base32hex, the alphabet interactsh servers match ids in.
const idAlphabet = "0123456789abcdefghijklmnopqrstuv"

// nonceAlphabet is z-base-32, the alphabet interactsh nonces are drawn from.
const nonceAlphabet = "ybndrfg8ejkmcpqxot1uwisza345h769"

// maxHostnameLength is the longest host name DNS allows, without the root dot.
const maxHostnameLength = 253

// maxFeedLine bounds one interaction line; a longer one is dropped.
const maxFeedLine = 4 << 20

// feedTailSize is how many of the last bytes read are kept. If the bytes just
// before the read offset no longer match them, the file was rewritten or
// replaced under the same inode, and reading starts over.
const feedTailSize = 4 << 10

type feedState uint8

const (
	feedIdle feedState = iota
	feedPolling
	feedStopping
	feedClosed
)

// feedSource serves a registration that another program owns and polls. It
// builds interaction URLs from that registration's correlation id and domain,
// and reads the interactions the owner appends to a file, one JSON object per
// line in interactsh's format. Nuclei never talks to the interactsh server, so
// it needs neither the server's token nor the registration's private key.
type feedSource struct {
	path          string
	correlationID string
	domain        string
	nonceLength   int

	mu    sync.Mutex
	state feedState
	quit  chan struct{}
	done  chan struct{}

	// Read only by the polling goroutine.
	offset     int64
	tail       []byte // the last feedTailSize bytes before offset
	partial    []byte
	discarding bool
	fileInfo   os.FileInfo
}

func newFeedSource(path, correlationID, domain string) (*feedSource, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, errkit.Wrap(err, "could not open interactsh feed")
	}
	defer func() { _ = file.Close() }()

	s := &feedSource{
		path:          path,
		correlationID: strings.ToLower(correlationID),
		domain:        strings.ToLower(strings.TrimSuffix(domain, ".")),
		nonceLength:   settings.CorrelationIdNonceLengthDefault,
	}
	if err := s.skipExisting(file); err != nil {
		return nil, errkit.Wrap(err, "could not read interactsh feed")
	}
	return s, nil
}

// skipExisting starts reading at the feed's current end. Every URL is issued
// after this, so no line already in the feed can match one: reading the
// registration's history would only fill the interaction cache. A line the
// owner is still writing is skipped up to its newline.
func (s *feedSource) skipExisting(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	// A feed truncated since Stat leaves a tail that no longer matches, so
	// the first read starts over, as for any other truncation.
	tail := make([]byte, min(info.Size(), feedTailSize))
	if _, err := file.ReadAt(tail, info.Size()-int64(len(tail))); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	s.offset, s.tail, s.fileInfo = info.Size(), tail, info
	s.discarding = len(tail) > 0 && tail[len(tail)-1] != '\n'
	return nil
}

// URL returns a new host name under the registration: the correlation id and a
// random nonce as one label, then the domain.
func (s *feedSource) URL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == feedClosed {
		return ""
	}
	nonce := make([]byte, s.nonceLength)
	_, _ = rand.Read(nonce)
	for i, b := range nonce {
		nonce[i] = nonceAlphabet[b&31]
	}
	return s.correlationID + string(nonce) + "." + s.domain
}

// StartPolling reads new interactions every duration and passes each one that
// belongs to the registration to callback.
func (s *feedSource) StartPolling(duration time.Duration, callback client.InteractionCallback) error {
	if duration <= 0 {
		return errors.New("poll duration must be positive")
	}
	if callback == nil {
		return errors.New("interaction callback must not be nil")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != feedIdle {
		if s.state == feedClosed {
			return errors.New("client is closed")
		}
		return errors.New("client is already polling")
	}
	s.state = feedPolling
	s.quit = make(chan struct{})
	s.done = make(chan struct{})
	go func() {
		defer close(s.done)
		ticker := time.NewTicker(duration)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				s.readLogged(callback)
			case <-s.quit:
				// Whatever the owner wrote during the cooldown still counts.
				s.readLogged(callback)
				return
			}
		}
	}()
	return nil
}

// StopPolling reads the feed one last time and stops.
func (s *feedSource) StopPolling() error {
	s.mu.Lock()
	if s.state != feedPolling {
		s.mu.Unlock()
		return errors.New("client is not polling")
	}
	s.state = feedStopping
	quit, done := s.quit, s.done
	close(quit)
	s.mu.Unlock()

	<-done

	s.mu.Lock()
	s.state = feedIdle
	s.mu.Unlock()
	return nil
}

// Close stops issuing URLs. The registration and the feed belong to their
// owner, so there is nothing to deregister.
func (s *feedSource) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == feedPolling || s.state == feedStopping {
		return errors.New("client should stop polling before closing")
	}
	if s.state != feedIdle {
		return errors.New("client is already closed")
	}
	s.state = feedClosed
	return nil
}

func (s *feedSource) readLogged(callback client.InteractionCallback) {
	if err := s.read(callback); err != nil {
		gologger.Warning().Msgf("Could not read interactsh feed %s: %s", s.path, err)
	}
}

// read passes on the complete lines appended since the last read. A line the
// owner is still writing waits for the next read.
func (s *feedSource) read(callback client.InteractionCallback) error {
	file, err := os.Open(s.path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()

	info, err := file.Stat()
	if err != nil {
		return err
	}
	// Start over if the file was replaced or rewritten. A different inode
	// means a new file, but the same inode does not prove it is the same file:
	// a file deleted and recreated can reuse the inode, one truncated in place
	// keeps it, and either may have grown past the offset since. Comparing the
	// bytes just before the offset with the ones read there catches both.
	if s.fileInfo != nil && (!os.SameFile(s.fileInfo, info) || info.Size() < s.offset || !s.tailMatches(file)) {
		s.offset, s.tail, s.partial, s.discarding = 0, nil, nil, false
	}
	s.fileInfo = info
	if _, err := file.Seek(s.offset, io.SeekStart); err != nil {
		return err
	}

	// Read only up to the size the file had when this read began. Otherwise a
	// feed that grows as fast as it is read would keep this read, and so
	// StopPolling, from ever returning. Later lines are read next time.
	reader := bufio.NewReaderSize(io.LimitReader(file, info.Size()-s.offset), 32*1024)
	for {
		data, readErr := reader.ReadSlice('\n')
		s.offset += int64(len(data))
		if len(data) > 0 {
			s.rememberTail(data)
			s.consume(data, callback)
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			if errors.Is(readErr, bufio.ErrBufferFull) {
				continue
			}
			return readErr
		}
	}
}

// tailMatches reports whether the bytes before the offset are still the ones
// read there.
func (s *feedSource) tailMatches(file *os.File) bool {
	got := make([]byte, len(s.tail))
	n, _ := file.ReadAt(got, s.offset-int64(len(s.tail)))
	return n == len(s.tail) && bytes.Equal(got, s.tail)
}

// rememberTail keeps the last feedTailSize bytes read.
func (s *feedSource) rememberTail(data []byte) {
	if len(data) >= feedTailSize {
		s.tail = append(s.tail[:0], data[len(data)-feedTailSize:]...)
		return
	}
	s.tail = append(s.tail, data...)
	if extra := len(s.tail) - feedTailSize; extra > 0 {
		s.tail = append(s.tail[:0], s.tail[extra:]...)
	}
}

func (s *feedSource) consume(data []byte, callback client.InteractionCallback) {
	if s.discarding {
		if newline := bytes.IndexByte(data, '\n'); newline >= 0 {
			s.discarding = false
			data = data[newline+1:]
		} else {
			return
		}
	}

	buf := append(s.partial, data...)
	start := 0
	for {
		newline := bytes.IndexByte(buf[start:], '\n')
		if newline < 0 {
			break
		}
		newline += start
		s.processLine(buf[start:newline], callback)
		start = newline + 1
	}

	s.partial = append(s.partial[:0], buf[start:]...)
	if len(s.partial) > maxFeedLine {
		gologger.Warning().Msgf("Dropping an interactsh feed line longer than %d bytes", maxFeedLine)
		s.partial = nil
		s.discarding = true
	}
}

func (s *feedSource) processLine(line []byte, callback client.InteractionCallback) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return
	}
	if len(line) > maxFeedLine {
		gologger.Warning().Msgf("Dropping an interactsh feed line longer than %d bytes", maxFeedLine)
		return
	}
	interaction := &interactshTypes.Interaction{}
	if err := json.Unmarshal(line, interaction); err != nil {
		gologger.Verbose().Msgf("Skipping an unreadable interactsh feed line: %s", err)
		return
	}
	interaction.UniqueID = strings.ToLower(interaction.UniqueID)
	if len(interaction.UniqueID) != len(s.correlationID)+s.nonceLength ||
		!strings.HasPrefix(interaction.UniqueID, s.correlationID) ||
		strings.Trim(interaction.UniqueID[len(s.correlationID):], nonceAlphabet) != "" {
		return
	}
	callback(interaction)
}

// ValidateFeedOptions checks that feed mode is fully configured.
func ValidateFeedOptions(correlationID, domain, path string) error {
	if correlationID == "" || domain == "" || path == "" {
		return errors.New("-interactsh-correlation-id, -interactsh-domain and -interactsh-feed must be set together")
	}
	correlationID = strings.ToLower(correlationID)
	if len(correlationID) != settings.CorrelationIdLengthDefault || !containsOnly(correlationID, idAlphabet) {
		return fmt.Errorf("-interactsh-correlation-id must be %d characters of %s", settings.CorrelationIdLengthDefault, idAlphabet)
	}
	if !validFeedDomain(domain) {
		return fmt.Errorf("-interactsh-domain must be a bare domain without scheme, port or path: %q", domain)
	}
	// URL puts one label (correlation id plus nonce) and a dot in front of
	// the domain, and the whole host name must fit in DNS's 253 bytes.
	if maxDomain := maxHostnameLength - settings.CorrelationIdLengthDefault - settings.CorrelationIdNonceLengthDefault - 1; len(strings.TrimSuffix(domain, ".")) > maxDomain {
		return fmt.Errorf("-interactsh-domain must be at most %d bytes, so the interaction host names stay within %d: %q", maxDomain, maxHostnameLength, domain)
	}
	return nil
}

// CheckFeedFile checks that path is a regular file that can be opened. The
// feed is read by size and offset, which only a regular file has. The type is
// checked before opening, because opening a FIFO blocks until a writer appears.
func CheckFeedFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return errkit.Wrap(err, "could not open interactsh feed")
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("interactsh feed %s is not a regular file", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return errkit.Wrap(err, "could not open interactsh feed")
	}
	_ = file.Close()
	return nil
}

func containsOnly(value, alphabet string) bool {
	for _, char := range value {
		if !strings.ContainsRune(alphabet, char) {
			return false
		}
	}
	return true
}

func validFeedDomain(domain string) bool {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	if domain == "" || strings.ContainsAny(domain, ":/ \t\r\n") || strings.Contains(domain, "..") {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			!containsOnly(label, "abcdefghijklmnopqrstuvwxyz0123456789-") {
			return false
		}
	}
	return true
}
