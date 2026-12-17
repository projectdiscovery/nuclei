package interactsh

import (
	"regexp"

	interactshTypes "github.com/projectdiscovery/interactsh/pkg/types"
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
	GetHostname() string
	SetInteractionCallback(cb func(interaction *interactshTypes.Interaction, foundRequest *RequestData))
	NewRequestScope() *RequestScope
}
