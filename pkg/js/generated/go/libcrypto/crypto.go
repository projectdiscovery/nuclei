package crypto

import (
	lib_crypto "github.com/projectdiscovery/nuclei/v3/pkg/js/libs/crypto"

	"github.com/projectdiscovery/goja"
	"github.com/projectdiscovery/nuclei/v3/pkg/js/gojs"
)

var (
	module = gojs.NewGojaModule("nuclei/crypto")
)

func init() {
	module.Set(
		gojs.Objects{
			// Functions
			"DHComputeSecret":   lib_crypto.DHComputeSecret,
			"DHGenerateKeyPair": lib_crypto.DHGenerateKeyPair,
			"DHGroup":           lib_crypto.DHGroup,
			"Decrypt":           lib_crypto.Decrypt,
			"ECDH":              lib_crypto.ECDH,
			"Encrypt":           lib_crypto.Encrypt,
			"GenerateKeyPair":   lib_crypto.GenerateKeyPair,
			"HKDF":              lib_crypto.HKDF,
			"HMAC":              lib_crypto.HMAC,
			"Hash":              lib_crypto.Hash,
			"ModPow":            lib_crypto.ModPow,
			"NewDecryptor":      lib_crypto.NewDecryptor,
			"NewEncryptor":      lib_crypto.NewEncryptor,
			"Open":              lib_crypto.Open,
			"PBKDF2":            lib_crypto.PBKDF2,
			"Pad":               lib_crypto.Pad,
			"RSAEncrypt":        lib_crypto.RSAEncrypt,
			"RSAVerify":         lib_crypto.RSAVerify,
			"Seal":              lib_crypto.Seal,
			"Unpad":             lib_crypto.Unpad,

			// Var and consts

			// Objects / Classes
			"Cipher": gojs.GetClassConstructor[lib_crypto.Cipher](&lib_crypto.Cipher{}),
		},
	).Register()
}

func Enable(runtime *goja.Runtime) {
	module.Enable(runtime)
}
