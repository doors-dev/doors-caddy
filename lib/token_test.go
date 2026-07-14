package lib

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"net/netip"
	"testing"
)

func TestNewTokenCipher_ValidSecret(t *testing.T) {
	// NewTokenCipher returns a concrete struct value, so a nil check is vacuous.
	// Prove instead that every accepted key size (AES-128/192/256) yields a
	// cipher that actually round-trips an address.
	keys := []string{
		"16-byte-key-A!@#",                 // 16 bytes -> AES-128
		"24-byte-key-rightTHERE!X",         // 24 bytes -> AES-192
		"32-byte-key-exactly-right-HERE!1", // 32 bytes -> AES-256
	}
	ip := netip.MustParseAddr("203.0.113.9")
	for _, key := range keys {
		secret := base64.StdEncoding.EncodeToString([]byte(key))
		c, err := NewTokenCipher(secret)
		if err != nil {
			t.Errorf("NewTokenCipher(%d-byte key) unexpected error: %v", len(key), err)
			continue
		}
		decoded, err := c.Decode(c.Encode(ip))
		if err != nil {
			t.Errorf("%d-byte key: round-trip Decode error: %v", len(key), err)
			continue
		}
		if decoded != ip {
			t.Errorf("%d-byte key: round-trip mismatch: got %v, want %v", len(key), decoded, ip)
		}
	}
}

func TestNewTokenCipher_InvalidBase64(t *testing.T) {
	_, err := NewTokenCipher("not-valid-base64!!!")
	if err == nil {
		t.Fatal("expected error for invalid base64")
	}
}

func TestNewTokenCipher_InvalidKeySize(t *testing.T) {
	_, err := NewTokenCipher(base64.StdEncoding.EncodeToString([]byte("short")))
	if err == nil {
		t.Fatal("expected error for invalid key size")
	}
}

func TestTokenCipher_RoundTrip_IPv4(t *testing.T) {
	c := mustCipher(t)
	original := netip.MustParseAddr("10.0.0.1")
	token := c.Encode(original)
	decoded, err := c.Decode(token)
	if err != nil {
		t.Fatalf("Decode error: %v", err)
	}
	if decoded != original {
		t.Errorf("round-trip failed: got %v, want %v", decoded, original)
	}
}

func TestTokenCipher_RoundTrip_IPv6(t *testing.T) {
	c := mustCipher(t)
	original := netip.MustParseAddr("2001:db8::1")
	token := c.Encode(original)
	decoded, err := c.Decode(token)
	if err != nil {
		t.Fatalf("Decode error: %v", err)
	}
	if decoded != original {
		t.Errorf("round-trip failed: got %v, want %v", decoded, original)
	}
}

func TestTokenCipher_RandomNonce(t *testing.T) {
	c := mustCipher(t)
	ip := netip.MustParseAddr("192.168.1.1")
	t1 := c.Encode(ip)
	t2 := c.Encode(ip)
	if t1 == t2 {
		t.Error("two encodes of same IP should produce different tokens (random nonce)")
	}
}

func TestTokenCipher_Decode_InvalidBase64(t *testing.T) {
	c := mustCipher(t)
	_, err := c.Decode("!@#$not base64")
	if err == nil {
		t.Fatal("expected error")
	}
	if !errors.Is(err, ErrorBase64) {
		t.Errorf("error should wrap ErrorBase64, got: %v", err)
	}
}

func TestTokenCipher_Decode_TamperedToken(t *testing.T) {
	c := mustCipher(t)
	ip := netip.MustParseAddr("10.0.0.5")
	token := c.Encode(ip)
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		t.Fatalf("failed to decode token: %v", err)
	}
	b[len(b)-1] ^= 0xFF
	tampered := base64.RawURLEncoding.EncodeToString(b)
	_, err = c.Decode(tampered)
	if err == nil {
		t.Fatal("expected error for tampered token")
	}
	if !errors.Is(err, ErrorCipher) {
		t.Errorf("error should wrap ErrorCipher, got: %v", err)
	}
}

func TestTokenCipher_Decode_WrongKey(t *testing.T) {
	c1 := mustCipherWithSecret(t, "16-byte-key-A!@#")
	c2 := mustCipherWithSecret(t, "other-16byte-key")
	ip := netip.MustParseAddr("10.0.0.5")
	token := c1.Encode(ip)
	_, err := c2.Decode(token)
	if err == nil {
		t.Fatal("expected error when decrypting with wrong key")
	}
	if !errors.Is(err, ErrorCipher) {
		t.Errorf("error should wrap ErrorCipher, got: %v", err)
	}
}

func TestTokenCipher_Decode_AADMismatch(t *testing.T) {
	// White-box domain-separation test. Build a parallel AEAD from the SAME AES
	// key but seal WITHOUT the domain-separation aad. Production Decode supplies
	// aad, so authentication must fail (ErrorCipher). Sealing with empty aad
	// mirrors what production would produce if the aad argument were dropped from
	// Seal/Open, so this test fails if aad is removed from both.
	key := []byte("16-byte-key-here")
	c, err := NewTokenCipher(base64.StdEncoding.EncodeToString(key))
	if err != nil {
		t.Fatalf("NewTokenCipher: %v", err)
	}
	ip := netip.MustParseAddr("10.0.0.7")

	// Sanity: a token from the production path (Encode uses aad) round-trips.
	got, err := c.Decode(c.Encode(ip))
	if err != nil {
		t.Fatalf("production round-trip Decode error: %v", err)
	}
	if got != ip {
		t.Fatalf("production round-trip mismatch: got %v, want %v", got, ip)
	}

	// Parallel AEAD with the same key but no aad binding.
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	altAead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatalf("NewGCMWithRandomNonce: %v", err)
	}
	ciphertext := altAead.Seal(nil, nil, ip.AsSlice(), nil) // empty aad != production aad
	token := base64.RawURLEncoding.EncodeToString(ciphertext)

	if _, err := c.Decode(token); err == nil {
		t.Fatal("expected error decoding token sealed with mismatched AAD")
	} else if !errors.Is(err, ErrorCipher) {
		t.Errorf("error should wrap ErrorCipher, got: %v", err)
	}
}

func TestTokenCipher_Decode_BadPlaintextLength(t *testing.T) {
	// Decode's third failure mode: decryption succeeds but the plaintext is
	// neither 4 nor 16 bytes, so netip.AddrFromSlice returns ok=false. Seal a
	// 5-byte plaintext with the production key AND aad so Open succeeds and the
	// only failure is the address parse (ErrorParse).
	key := []byte("16-byte-key-here")
	c, err := NewTokenCipher(base64.StdEncoding.EncodeToString(key))
	if err != nil {
		t.Fatalf("NewTokenCipher: %v", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	altAead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatalf("NewGCMWithRandomNonce: %v", err)
	}
	ciphertext := altAead.Seal(nil, nil, []byte{1, 2, 3, 4, 5}, aad)
	token := base64.RawURLEncoding.EncodeToString(ciphertext)

	if _, err := c.Decode(token); err == nil {
		t.Fatal("expected error for non-address plaintext length")
	} else if !errors.Is(err, ErrorParse) {
		t.Errorf("error should be ErrorParse, got: %v", err)
	}
}

func TestTokenCipher_Decode_EmptyToken(t *testing.T) {
	c := mustCipher(t)
	// "" base64-decodes to zero bytes without error, so the failure surfaces at
	// aead.Open (no room for the nonce/tag) as an authentication failure.
	_, err := c.Decode("")
	if err == nil {
		t.Fatal("expected error for empty token")
	}
	if !errors.Is(err, ErrorCipher) {
		t.Errorf("error should wrap ErrorCipher, got: %v", err)
	}
}

func TestTokenCipher_TokenFormat(t *testing.T) {
	c := mustCipher(t)
	ip := netip.MustParseAddr("10.0.0.1")
	token := c.Encode(ip)
	for _, ch := range token {
		if ch == '+' || ch == '/' || ch == '=' {
			t.Errorf("token should use raw-URL encoding (no padding), got char %q in %q", ch, token)
		}
	}
}

func mustCipher(t *testing.T) TokenCipher {
	t.Helper()
	return mustCipherWithSecret(t, "16-byte-key-here")
}

func mustCipherWithSecret(t *testing.T, key string) TokenCipher {
	t.Helper()
	secret := base64.StdEncoding.EncodeToString([]byte(key))
	c, err := NewTokenCipher(secret)
	if err != nil {
		t.Fatalf("failed to create cipher: %v", err)
	}
	return c
}
