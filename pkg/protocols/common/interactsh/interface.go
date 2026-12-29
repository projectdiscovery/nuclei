package interactsh

import (
	"regexp"

	interactshTypes "github.com/projectdiscovery/interactsh/pkg/types"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
)

type IClient interface {
	AlreadyMatched(data *RequestData) bool
	URL() (string, error)
	Close() bool
	Replace(data string, interactshURLs []string) (string, []string)
	ReplaceWithMarker(data string, regex *regexp.Regexp, interactshURLs []string) (string, []string)
	NewURL() (string, error)
	NewURLWithData(data string) (string, error)
	MakePlaceholders(urls []string, data map[string]interface{})
	RequestEvent(interactshURLs []string, data *RequestData)
	// SetResultNotPersistedHook installs the callback that reports an
	// interaction whose result could not be written, with the resume entry that
	// owns it.
	SetResultNotPersistedHook(hook func(input string, owner *contextargs.InteractionOwner))
	GetHostname() string
	SetInteractionCallback(cb func(interaction *interactshTypes.Interaction, foundRequest *RequestData))
	NewRequestScope() *RequestScope
}
