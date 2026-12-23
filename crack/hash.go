// Package crack recovers passwords from unsalted hashes with a wordlist and a
// few mangling rules. It only ever works on digests it is given.
package crack

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Algorithm is one of the supported hash functions.
type Algorithm int

const (
	MD5 Algorithm = iota
	NTLM
	SHA1
	SHA256
	algorithms
)

var names = [algorithms]string{"MD5", "NTLM", "SHA-1", "SHA-256"}

var hexLen = [algorithms]int{32, 32, 40, 64}

func (a Algorithm) String() string { return names[a] }

// ParseAlgorithm reads a name such as "md5", "ntlm", "sha1" or "SHA-256".
func ParseAlgorithm(s string) (Algorithm, error) {
	key := strings.ReplaceAll(strings.ToLower(s), "-", "")
	for a, n := range names {
		if key == strings.ReplaceAll(strings.ToLower(n), "-", "") {
			return Algorithm(a), nil
		}
	}
	return 0, fmt.Errorf("unknown type %q (md5, ntlm, sha1 or sha256)", s)
}

// Target is one hash to recover.
type Target struct {
	Algorithm Algorithm
	// Assumed is set when the length fits more than one supported algorithm and
	// none was forced. AlsoFits then lists the others.
	Assumed  bool
	AlsoFits []Algorithm
	digest   string // raw bytes
}

// Parse reads a hex digest. With forced nil the algorithm comes from the length.
func Parse(s string, forced *Algorithm) (Target, error) {
	raw, err := hex.DecodeString(s)
	if err != nil {
		if errors.Is(err, hex.ErrLength) {
			return Target{}, fmt.Errorf("odd number of hex characters (%d)", len(s))
		}
		return Target{}, errors.New("not a plain hex hash")
	}
	t := Target{digest: string(raw)}
	if forced != nil {
		if len(s) != hexLen[*forced] {
			return Target{}, fmt.Errorf("%s needs %d hex characters, got %d", *forced, hexLen[*forced], len(s))
		}
		t.Algorithm = *forced
		return t, nil
	}
	var fits []Algorithm
	for a, n := range hexLen {
		if n == len(s) {
			fits = append(fits, Algorithm(a))
		}
	}
	if len(fits) == 0 {
		return Target{}, fmt.Errorf("%d hex characters fits none of MD5, NTLM, SHA-1, SHA-256", len(s))
	}
	t.Algorithm, t.AlsoFits, t.Assumed = fits[0], fits[1:], len(fits) > 1
	return t, nil
}

// hasher computes digests, reusing its buffers. One per goroutine.
type hasher struct {
	sum  [32]byte
	wide []byte
}

// digest returns the raw digest of word. The result is valid until the next call.
func (h *hasher) digest(a Algorithm, word []byte) []byte {
	switch a {
	case MD5:
		s := md5.Sum(word)
		return h.sum[:copy(h.sum[:], s[:])]
	case NTLM:
		h.wide = utf16LE(h.wide[:0], word)
		s := md4Sum(h.wide)
		return h.sum[:copy(h.sum[:], s[:])]
	case SHA1:
		s := sha1.Sum(word)
		return h.sum[:copy(h.sum[:], s[:])]
	default:
		h.sum = sha256.Sum256(word)
		return h.sum[:]
	}
}

// utf16LE appends word as UTF-16LE. A word that is not valid UTF-8 is taken as
// one character per byte (Latin-1).
func utf16LE(dst, word []byte) []byte {
	if !utf8.Valid(word) {
		for _, b := range word {
			dst = append(dst, b, 0)
		}
		return dst
	}
	for len(word) > 0 {
		r, n := utf8.DecodeRune(word)
		word = word[n:]
		if hi, lo := utf16.EncodeRune(r); hi != utf8.RuneError {
			dst = binary.LittleEndian.AppendUint16(dst, uint16(hi))
			dst = binary.LittleEndian.AppendUint16(dst, uint16(lo))
			continue
		}
		dst = binary.LittleEndian.AppendUint16(dst, uint16(r))
	}
	return dst
}
