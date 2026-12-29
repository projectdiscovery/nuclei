package globalmatchers

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"sync"

	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
)

// Storage is a struct that holds the global matchers.
//
// Templates are compiled concurrently, so the items are added from several
// goroutines while the scan reads them: every field is guarded by mu.
type Storage struct {
	mu       sync.RWMutex
	requests []*Item
	// operators holds the operators of every item as json, for Reads
	operators []byte
}

// Callback is called when a global matcher is matched.
// It receives internal event & result of the operator execution.
type Callback func(event output.InternalEvent, result *operators.Result)

// Item is a struct that holds the global matchers
// details for a template
type Item struct {
	TemplateID   string
	TemplatePath string
	TemplateInfo model.Info
	Operators    []*operators.Operators
	// Match and Extract evaluate this template's operators in its own
	// sandbox instead of the response producer's.
	Match   operators.MatchFunc
	Extract operators.ExtractFunc
}

// New creates a new storage for global matchers
func New() *Storage {
	return &Storage{requests: make([]*Item, 0)}
}

// hasStorage checks if the Storage is initialized
func (s *Storage) hasStorage() bool {
	return s != nil
}

// AddOperator adds a new operator to the global matchers
func (s *Storage) AddOperator(item *Item) {
	if !s.hasStorage() {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.requests = append(s.requests, item)
	if data, err := json.Marshal(item.Operators); err == nil {
		s.operators = append(s.operators, data...)
	}
}

// items returns the items added so far. The slice is copied under the lock so
// a caller can walk it while another goroutine adds an item.
func (s *Storage) items() []*Item {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return slices.Clone(s.requests)
}

// Reads reports whether any global matcher may read one of parts.
func (s *Storage) Reads(parts ...string) bool {
	if !s.hasStorage() {
		return false
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	return slices.ContainsFunc(parts, func(part string) bool { return bytes.Contains(s.operators, []byte(part)) })
}

// HasMatchers returns true if we have global matchers
func (s *Storage) HasMatchers() bool {
	if !s.hasStorage() {
		return false
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	return len(s.requests) > 0
}

// NeedsResponse returns true if any global matcher operator requires the full response.
func (s *Storage) NeedsResponse() bool {
	if !s.hasStorage() {
		return false
	}
	for _, item := range s.items() {
		for _, operator := range item.Operators {
			if operator.NeedsResponse() {
				return true
			}
		}
	}
	return false
}

// Match matches the global matchers against the response
func (s *Storage) Match(
	event output.InternalEvent,
	matchFunc operators.MatchFunc,
	extractFunc operators.ExtractFunc,
	isDebug bool,
	callback Callback,
) {
	for _, item := range s.items() {
		match := matchFunc
		if item.Match != nil {
			match = item.Match
		}
		extract := extractFunc
		if item.Extract != nil {
			extract = item.Extract
		}
		for _, operator := range item.Operators {
			newEvent := maps.Clone(event)
			newEvent.Set("origin-template-id", event["template-id"])
			newEvent.Set("origin-template-info", event["template-info"])
			newEvent.Set("origin-template-path", event["template-path"])
			newEvent.Set("template-id", item.TemplateID)
			newEvent.Set("template-info", item.TemplateInfo)
			newEvent.Set("template-path", item.TemplatePath)
			newEvent.Set("global-matchers", true)

			result, matched := operator.Execute(newEvent, match, extract, isDebug)
			if !matched {
				continue
			}

			callback(newEvent, result)
		}
	}
}
