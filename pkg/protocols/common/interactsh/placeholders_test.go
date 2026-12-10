package interactsh

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMakePlaceholdersNamesEncodedMarkers(t *testing.T) {
	tests := []struct {
		marker, urlKey, idKey string
	}{
		{"{{interactsh-url}}", "interactsh-url", "interactsh-id"},
		{"{{interactsh-url_2}}", "interactsh-url_2", "interactsh-id_2"},
		{"%7B%7Binteractsh-url%7D%7D", "interactsh-url", "interactsh-id"},
		{"%7b%7binteractsh-url_1%7d%7d", "interactsh-url_1", "interactsh-id_1"},
	}

	for _, test := range tests {
		t.Run(test.marker, func(t *testing.T) {
			client := &Client{options: DefaultOptions(nil, nil, nil)}
			client.initializeCaches()
			require.NoError(t, client.interactshURLs.Set("abc123.oast.example", test.marker))

			data := map[string]interface{}{}
			client.MakePlaceholders([]string{"abc123.oast.example"}, data)

			require.Equal(t, "abc123.oast.example", data[test.urlKey])
			require.Equal(t, "abc123", data[test.idKey])
		})
	}
}
