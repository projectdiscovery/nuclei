package dataformat

import "testing"

func TestFormDecodeEncode_DuplicateParameters(t *testing.T) {
	form := NewForm()
	decoded, err := form.Decode("foo=a&foo=b&foo=c")
	if err != nil {
		t.Fatal(err)
	}

	encoded, err := form.Encode(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if encoded != "foo=a&foo=b&foo=c" {
		t.Fatalf("unexpected form encoding: %q", encoded)
	}
}

func TestFormDecodeEncode_DoesNotMergePrefixParameterNames(t *testing.T) {
	form := NewForm()
	decoded, err := form.Decode("foo=a&foobar=b&foobar=c")
	if err != nil {
		t.Fatal(err)
	}

	encoded, err := form.Encode(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if encoded != "foo=a&foobar=b&foobar=c" {
		t.Fatalf("unexpected form encoding: %q", encoded)
	}
}

func TestFormDecodeEncode_KeepsParametersNamedLikeNormalizedKeys(t *testing.T) {
	form := NewForm()
	decoded, err := form.Decode("address=home&address_1=apt5")
	if err != nil {
		t.Fatal(err)
	}

	encoded, err := form.Encode(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if encoded != "address=home&address_1=apt5" {
		t.Fatalf("unexpected form encoding: %q", encoded)
	}
}

func TestFormEncode_DuplicateParameterAliasAfterClone(t *testing.T) {
	form := NewForm()
	decoded, err := form.Decode("foo=a&foo=b&foo_2=c")
	if err != nil {
		t.Fatal(err)
	}

	cloned := decoded.Clone()
	cloned.Set("foo_1", "x")

	encoded, err := form.Encode(cloned)
	if err != nil {
		t.Fatal(err)
	}
	if encoded != "foo=x&foo=b&foo_2=c" {
		t.Fatalf("unexpected form encoding: %q", encoded)
	}
}

func TestFormDecodeEncode_DuplicateParametersWithAliasNameCollision(t *testing.T) {
	form := NewForm()
	decoded, err := form.Decode("foo=a&foo=b&foo=c&foo_1=z")
	if err != nil {
		t.Fatal(err)
	}

	encoded, err := form.Encode(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if encoded != "foo=a&foo=b&foo=c&foo_1=z" {
		t.Fatalf("unexpected form encoding: %q", encoded)
	}
}

func TestFormDecodeEncode_DuplicateParametersKeepOrder(t *testing.T) {
	form := NewForm()
	decoded, err := form.Decode("a=1&foo=x&foo=y&b=2")
	if err != nil {
		t.Fatal(err)
	}

	encoded, err := form.Encode(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if encoded != "a=1&foo=x&foo=y&b=2" {
		t.Fatalf("unexpected form encoding: %q", encoded)
	}
}
