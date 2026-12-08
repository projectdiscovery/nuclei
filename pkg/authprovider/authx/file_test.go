package authx

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/stores/yaml"
	"github.com/getsops/sops/v3/version"
	"github.com/stretchr/testify/require"
)

func TestSecretsUnmarshal(t *testing.T) {
	data, err := GetAuthDataFromFile("testData/example-auth.yaml")
	require.NoError(t, err, "could not read secrets file")
	require.NotNil(t, data, "could not read secrets file")

	t.Run("encrypted", func(t *testing.T) {
		loc := encryptAuthFile(t, "testData/example-auth.yaml")
		decryptedData, err := GetAuthDataFromFile(loc)
		require.NoError(t, err, "could not read encrypted secrets file")
		require.NotNil(t, decryptedData, "could not read secrets file")
		require.Equal(t, data, decryptedData, "decrypted data should match original data")

		for _, s := range decryptedData.Secrets {
			require.NoError(t, s.Validate(), "could not validate secret")
		}

		for _, d := range decryptedData.Dynamic {
			require.NoError(t, d.Validate(), "could not validate dynamic")
		}
	})

	for _, s := range data.Secrets {
		require.NoError(t, s.Validate(), "could not validate secret")
	}

	for _, d := range data.Dynamic {
		require.NoError(t, d.Validate(), "could not validate dynamic")
	}
}

func encryptAuthFile(t *testing.T, source string) string {
	t.Helper()

	plaintext, err := os.ReadFile(source)
	require.NoError(t, err)

	identity, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	t.Setenv(sopsage.SopsAgeKeyEnv, identity.String())

	masterKey, err := sopsage.MasterKeyFromRecipient(identity.Recipient().String())
	require.NoError(t, err)

	dataKey := make([]byte, 32)
	_, err = rand.Read(dataKey)
	require.NoError(t, err)
	require.NoError(t, masterKey.Encrypt(dataKey))

	store := yaml.NewStore(&config.YAMLStoreConfig{})
	branches, err := store.LoadPlainFile(plaintext)
	require.NoError(t, err)

	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			EncryptedRegex: `^(password|username|token|value|key|raw)$`,
			KeyGroups:      []sops.KeyGroup{{masterKey}},
			Version:        version.Version,
		},
	}

	cipher := aes.NewCipher()
	mac, err := tree.Encrypt(dataKey, cipher)
	require.NoError(t, err)
	tree.Metadata.LastModified = time.Now().UTC()
	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(
		mac,
		dataKey,
		tree.Metadata.LastModified.Format(time.RFC3339),
	)
	require.NoError(t, err)

	encrypted, err := store.EmitEncryptedFile(tree)
	require.NoError(t, err)
	require.Contains(t, string(encrypted), "sops:")
	require.NotContains(t, string(encrypted), "1a2b3c4d5e6f7g8h9i0j")

	path := filepath.Join(t.TempDir(), "example-auth.yaml")
	require.NoError(t, os.WriteFile(path, encrypted, 0600))
	return path
}

func TestCookieParse(t *testing.T) {
	tests := []struct {
		name, raw, key, value string
		wantErr               bool
	}{
		{"plain", "session=abc", "session", "abc", false},
		{"set-cookie prefix with attributes", "Set-Cookie: session=abc; Path=/; HttpOnly", "session", "abc", false},
		{"base64 padding in value", "session=YWJjZA==; Path=/", "session", "YWJjZA==", false},
		{"equals in value with prefix", "Set-Cookie: a=b=c; HttpOnly", "a", "b=c", false},
		{"lower case prefix", "set-cookie: a=b", "a", "b", false},
		{"upper case prefix", "SET-COOKIE: a=b", "a", "b", false},
		{"no space after prefix", "Set-Cookie:a=b", "a", "b", false},
		{"spaces around name and value", "Set-Cookie:  token = v ; Secure", "token", "v", false},
		{"empty value", "a=; Path=/", "a", "", false},
		{"no equals", "justaname; Path=/", "", "", true},
		{"empty name", "=value", "", "", true},
		{"prefix only", "Set-Cookie:", "", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Cookie{Raw: tt.raw}
			err := c.Parse()
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.key, c.Key)
			require.Equal(t, tt.value, c.Value)
		})
	}
}

func TestRawCookieParse(t *testing.T) {
	t.Run("value with base64 padding", func(t *testing.T) {
		c := &Cookie{Raw: "session=abc==; Path=/; HttpOnly"}
		require.NoError(t, c.Parse())
		require.Equal(t, "session", c.Key)
		require.Equal(t, "abc==", c.Value)
	})
	t.Run("set-cookie prefix and padded value", func(t *testing.T) {
		c := &Cookie{Raw: "Set-Cookie: token=eyJhbGc=; Secure"}
		require.NoError(t, c.Parse())
		require.Equal(t, "token", c.Key)
		require.Equal(t, "eyJhbGc=", c.Value)
	})
	t.Run("plain value", func(t *testing.T) {
		c := &Cookie{Raw: "plain=value; Path=/"}
		require.NoError(t, c.Parse())
		require.Equal(t, "plain", c.Key)
		require.Equal(t, "value", c.Value)
	})
	t.Run("empty value stays valid", func(t *testing.T) {
		c := &Cookie{Raw: "empty="}
		require.NoError(t, c.Parse())
		require.Equal(t, "empty", c.Key)
		require.Equal(t, "", c.Value)
	})
	t.Run("empty name rejected", func(t *testing.T) {
		c := &Cookie{Raw: "=value"}
		require.Error(t, c.Parse())
	})
}

// Validate must keep what Parse fills in: it parsed a copy of the cookie, so the
// stored cookie kept empty fields and the configured token never reached the
// request. Values with "=" (base64 padding) hit the same path.
func TestSecretValidateKeepsParsedRawCookiesWithEquals(t *testing.T) {
	for raw, want := range map[string][2]string{
		"session=abc":                   {"session", "abc"},
		"session=abc==":                 {"session", "abc=="},
		"session=a=b; Path=/; HttpOnly": {"session", "a=b"},
	} {
		s := &Secret{Type: string(CookiesAuth), Domains: []string{"example.com"}, Cookies: []Cookie{{Raw: raw}}}
		require.NoError(t, s.Validate(), raw)
		require.Equal(t, want[0], s.Cookies[0].Key, raw)
		require.Equal(t, want[1], s.Cookies[0].Value, raw)
	}
}

// A raw cookie that cannot be parsed must not put its value, "=" padding
// included, into the error: the value is usually a session secret.
func TestRawCookieErrorDoesNotLeakValue(t *testing.T) {
	for _, raw := range []string{"=s3cr3t==", "Set-Cookie: =s3cr3t==; Path=/", "s3cr3t; Path=/"} {
		c := &Cookie{Raw: raw}
		err := c.Parse()
		require.Error(t, err, raw)
		require.NotContains(t, err.Error(), "s3cr3t", raw)

		s := &Secret{Type: string(CookiesAuth), Domains: []string{"example.com"}, Cookies: []Cookie{{Raw: raw}}}
		err = s.Validate()
		require.Error(t, err, raw)
		require.NotContains(t, err.Error(), "s3cr3t", raw)
	}
}

func TestCookieParseErrorDoesNotLeakValue(t *testing.T) {
	c := &Cookie{Raw: "s3cr3t-session-value"}
	err := c.Parse()
	require.Error(t, err)
	require.NotContains(t, err.Error(), "s3cr3t-session-value")
}
