package keywrap_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/hepdevorg/baomem/internal/keywrap"
)

func decode(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}

	return b
}

// RFC 5649 section 6's vectors: a 20-byte key (several semiblocks) and a
// 7-byte one (the single-block case).
func TestRFC5649Vectors(t *testing.T) {
	t.Parallel()

	kek := decode(t, "5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8")

	for _, v := range []struct{ key, wrapped string }{
		{"c37b7e6492584340bed12207808941155068f738", "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a"},
		{"466f7250617369", "afbeb0f07dfbf5419200f2ccb50bb24f"},
	} {
		key, want := decode(t, v.key), decode(t, v.wrapped)

		wrapped, err := keywrap.Wrap(kek, key)
		if err != nil || !bytes.Equal(wrapped, want) {
			t.Fatalf("wrap %s: %x, %v", v.key, wrapped, err)
		}

		unwrapped, err := keywrap.Unwrap(kek, want)
		if err != nil || !bytes.Equal(unwrapped, key) {
			t.Fatalf("unwrap %s: %x, %v", v.wrapped, unwrapped, err)
		}

		tampered := bytes.Clone(want)
		tampered[len(tampered)-1] ^= 1

		if _, err := keywrap.Unwrap(kek, tampered); err == nil {
			t.Fatalf("a tampered wrapping of %s unwrapped", v.key)
		}
	}
}
