package crack

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// Published vectors: RFC 1321 (MD5), RFC 1320 (MD4), FIPS 180 examples (SHA-1,
// SHA-256) and the well-known NTLM hashes of "" and "password".
func TestPublishedVectors(t *testing.T) {
	const abc448 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
	digits := strings.Repeat("1234567890", 8)
	for _, v := range []struct {
		a        Algorithm
		in, want string
	}{
		{MD5, "", "d41d8cd98f00b204e9800998ecf8427e"},
		{MD5, "abc", "900150983cd24fb0d6963f7d28e17f72"},
		{MD5, "message digest", "f96b697d7cb7938d525a2f31aaf161d0"},
		{MD5, digits, "57edf4a22be3c955ac49da2e2107b67a"},
		{SHA1, "abc", "a9993e364706816aba3e25717850c26c9cd0d89d"},
		{SHA1, abc448, "84983e441c3bd26ebaae4aa1f95129e5e54670f1"},
		{SHA256, "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{SHA256, abc448, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
		{NTLM, "", "31d6cfe0d16ae931b73c59d7e0c089c0"},
		{NTLM, "password", "8846f7eaee8fb117ad06bdd830b7586c"},
	} {
		var h hasher
		if got := hex.EncodeToString(h.digest(v.a, []byte(v.in))); got != v.want {
			t.Errorf("%s(%q) = %s, want %s", v.a, v.in, got, v.want)
		}
	}
}

func TestMD4RFC1320(t *testing.T) {
	for in, want := range map[string]string{
		"":                           "31d6cfe0d16ae931b73c59d7e0c089c0",
		"a":                          "bde52cb31de33e46245e05fbdbd6fb24",
		"abc":                        "a448017aaf21d8525fc10ae87aa6729d",
		"message digest":             "d9130a8164549fe818874806e1c7014b",
		"abcdefghijklmnopqrstuvwxyz": "d79e1c308aa5bbcdeea8ed63df412da9",
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789": "043f8582f241db351ce627e153e7f0e4",
		strings.Repeat("1234567890", 8):                                  "e33b4ddc9c38f2199c3e7b164fcc0536",
	} {
		sum := md4Sum([]byte(in))
		if got := hex.EncodeToString(sum[:]); got != want {
			t.Errorf("md4(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestUTF16LE(t *testing.T) {
	for in, want := range map[string]string{
		"A": "4100", "é": "e900", "€": "ac20", "😀": "3dd800de",
		"\ufffd":   "fdff",
		"\xff\x00": "ff000000", // not UTF-8: one unit per byte
	} {
		if got := hex.EncodeToString(utf16LE(nil, []byte(in))); got != want {
			t.Errorf("utf16LE(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestParse(t *testing.T) {
	tg, err := Parse(strings.Repeat("AB", 16), nil)
	if err != nil || tg.Algorithm != MD5 || !tg.Assumed || len(tg.AlsoFits) != 1 || tg.AlsoFits[0] != NTLM {
		t.Fatalf("32 hex: %+v %v", tg, err)
	}
	ntlm := NTLM
	if tg, err = Parse(strings.Repeat("ab", 16), &ntlm); err != nil || tg.Algorithm != NTLM || tg.Assumed {
		t.Fatalf("forced: %+v %v", tg, err)
	}
	for n, a := range map[int]Algorithm{40: SHA1, 64: SHA256} {
		if tg, err = Parse(strings.Repeat("a", n), nil); err != nil || tg.Algorithm != a || tg.Assumed {
			t.Errorf("%d hex: %+v %v", n, tg, err)
		}
	}
	for _, bad := range []string{
		"", "abc", "zz" + strings.Repeat("a", 30), strings.Repeat("a", 30), strings.Repeat("a", 33),
		"$2a$05$MBCzKhG1KhezLh.0LRa0Kuw12nLJtpHy6DIaU.JAnqJUDYspHC.Ou", "user:5f4dcc3b5aa765d61d8327deb882cf99",
		strings.Repeat("a", 4096), "\x00\x1b[31m",
	} {
		if _, err := Parse(bad, nil); err == nil {
			t.Errorf("Parse(%.40q) accepted", bad)
		}
	}
	if _, err := Parse(strings.Repeat("a", 40), &ntlm); err == nil {
		t.Error("forced NTLM accepted 40 hex")
	}
	for in, want := range map[string]Algorithm{"md5": MD5, "NTLM": NTLM, "sha1": SHA1, "SHA-256": SHA256} {
		if a, err := ParseAlgorithm(in); err != nil || a != want {
			t.Errorf("ParseAlgorithm(%q) = %v %v", in, a, err)
		}
	}
	if _, err := ParseAlgorithm("bcrypt"); err == nil {
		t.Error("bcrypt accepted")
	}
}

func hashOf(t *testing.T, a Algorithm, pass string) Target {
	t.Helper()
	var h hasher
	tg, err := Parse(hex.EncodeToString(h.digest(a, []byte(pass))), &a)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func crackOne(t *testing.T, pass, words string, opt Options) *Match {
	t.Helper()
	var st Stats
	m, err := Run(context.Background(), []Target{hashOf(t, MD5, pass)}, strings.NewReader(words), opt, &st)
	if err != nil {
		t.Fatal(err)
	}
	return m[0]
}

func TestRules(t *testing.T) {
	for _, c := range []struct{ pass, word, rule string }{
		{"monkey", "monkey", "as is"},
		{"Monkey", "monkey", "capitalize"},
		{"p@ssword", "password", "swap a→@"},
		{"pa55word", "password", "swap s→5"},
		{"p@$$w0rd", "password", "all swaps"},
		{"P@$$w0rd", "password", "capitalize + all swaps"},
		{"dragon7", "dragon", "digits 7"},
		{"dragon07", "dragon", "digits 07"},
		{"dragon123", "dragon", "digits 123"},
		{"Summer2024", "summer", "capitalize + year 2024"},
		{"$umm3r1999", "summer", "all swaps + year 1999"},
		{"P@$$w0rd1", "password", "capitalize + all swaps + digits 1"},
	} {
		m := crackOne(t, c.pass, c.word+"\n", Options{Workers: 2, Rules: true})
		if m == nil || string(m.Password) != c.pass || m.Rule != c.rule {
			t.Errorf("%s from %s: got %+v, want rule %q", c.pass, c.word, m, c.rule)
		}
	}
	if crackOne(t, "Monkey", "monkey\n", Options{Workers: 1}) != nil {
		t.Error("rules ran with Rules off")
	}
}

// The reported match must not depend on which worker got there first.
func TestFirstMatchInWordlistOrderWins(t *testing.T) {
	words := strings.Repeat("filler\n", 700) + "secret\n" + strings.Repeat("filler\n", 700) + "Secret\n"
	for range 20 {
		m := crackOne(t, "Secret", words, Options{Workers: 8, Rules: true})
		if m == nil || m.Rule != "capitalize" || m.line != 701 {
			t.Fatalf("got %+v", m)
		}
	}
}

func TestBinaryAndOddWords(t *testing.T) {
	for _, pass := range []string{"\x00\xff\x1b", " spaced ", "tab\there", "naïve"} {
		for _, words := range []string{pass + "\n", "\ufeff" + pass + "\r\n", "x\n" + pass} {
			m := crackOne(t, pass, words, Options{Workers: 2})
			if m == nil || string(m.Password) != pass {
				t.Errorf("%q in %q: got %+v", pass, words, m)
			}
		}
	}
}

func TestHugeLinesAreSkipped(t *testing.T) {
	edge := strings.Repeat("e", MaxWord)
	words := strings.Repeat("x", 5<<20) + "\n" + strings.Repeat("y", MaxWord+1) + "\n" + edge + "\r\nlast\n"
	var st Stats
	m, err := Run(context.Background(), []Target{hashOf(t, SHA1, edge), hashOf(t, SHA256, "last")},
		strings.NewReader(words), Options{Workers: 2}, &st)
	if err != nil || m[0] == nil || m[1] == nil || st.Skipped.Load() != 2 {
		t.Fatalf("matches %v, skipped %d, err %v", m, st.Skipped.Load(), err)
	}
}

func TestEmptyListAndRepeatedHash(t *testing.T) {
	var st Stats
	tg := hashOf(t, MD5, "a")
	m, err := Run(context.Background(), []Target{tg}, strings.NewReader(""), Options{Workers: 4}, &st)
	if err != nil || m[0] != nil || st.Words.Load() != 0 {
		t.Fatalf("empty list: %v %v", m, err)
	}
	m, err = Run(context.Background(), []Target{tg, tg}, strings.NewReader("a\n"), Options{}, &st)
	if err != nil || m[0] == nil || m[1] == nil {
		t.Fatalf("repeated hash: %v %v", m, err)
	}
}

func TestReadErrorKeepsResults(t *testing.T) {
	broken := errors.New("disk gone")
	var st Stats
	m, err := Run(context.Background(), []Target{hashOf(t, MD5, "a"), hashOf(t, MD5, "zzz")},
		io.MultiReader(strings.NewReader("a\n"), iotest.ErrReader(broken)), Options{Workers: 2}, &st)
	if !errors.Is(err, broken) || m[0] == nil || m[1] != nil {
		t.Fatalf("%v %v", m, err)
	}
}

// endless never reaches EOF.
type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = '\n'
		if i%8 != 7 {
			p[i] = 'w'
		}
	}
	return len(p), nil
}

func TestStopsWhenAllFoundOrCancelled(t *testing.T) {
	var st Stats
	m, err := Run(context.Background(), []Target{hashOf(t, MD5, "wwwwwww")}, endless{}, Options{Workers: 4, Rules: true}, &st)
	if err != nil || m[0] == nil {
		t.Fatalf("all found: %v %v", m, err)
	}

	// A pipe that delivers one word and then stays open.
	pr, pw := io.Pipe()
	defer pw.Close()
	go pw.Write([]byte("a\n"))
	m, err = Run(context.Background(), []Target{hashOf(t, MD5, "a")}, pr, Options{Workers: 4}, &st)
	if err != nil || m[0] == nil {
		t.Fatalf("open pipe: %v %v", m, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var live Stats
	go func() {
		for live.Found.Load() == 0 {
		}
		cancel()
	}()
	m, err = Run(ctx, []Target{hashOf(t, MD5, "wwwwwww"), hashOf(t, MD5, "never")}, endless{}, Options{Workers: 4}, &live)
	if err != nil || m[0] == nil || m[1] != nil {
		t.Fatalf("cancelled: %v %v", m, err)
	}
}
