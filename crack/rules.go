package crack

import (
	"bytes"
	"strconv"
)

// Years tried by the year rule, inclusive.
const (
	FirstYear = 1950
	LastYear  = 2030
)

var suffixes = func() (s []suffix) {
	add := func(kind, text string) { s = append(s, suffix{kind + " " + text, []byte(text)}) }
	for i := 0; i < 10; i++ {
		add("digits", strconv.Itoa(i))
	}
	for i := 0; i < 100; i++ {
		add("digits", string([]byte{byte('0' + i/10), byte('0' + i%10)}))
	}
	add("digits", "123")
	add("digits", "1234")
	add("digits", "12345")
	for y := FirstYear; y <= LastYear; y++ {
		add("year", strconv.Itoa(y))
	}
	return s
}()

type suffix struct {
	name string
	text []byte
}

// swaps are tried one letter at a time; the ones marked all are also applied
// together.
var swaps = []struct {
	from, to byte
	all      bool
}{
	{'a', '@', true}, {'a', '4', false}, {'e', '3', true}, {'i', '1', true},
	{'o', '0', true}, {'s', '$', true}, {'s', '5', false},
}

// mangler turns one word into candidates, reusing its buffers.
type mangler struct {
	bases [4][]byte
	buf   []byte
}

// each calls try for the word and then for every rule applied to it, in a fixed
// order, until try returns false. Rules that would not change the word are
// skipped. rule is a label; candidate is only valid during the call.
func (m *mangler) each(word []byte, rules bool, try func(candidate []byte, rule func() string) bool) {
	label := func(s string) func() string { return func() string { return s } }
	if !try(word, label("as is")) || !rules {
		return
	}

	capped := append(m.bases[1][:0], word...)
	m.bases[1] = capped
	hasCap := len(capped) > 0 && capped[0] >= 'a' && capped[0] <= 'z'
	if hasCap {
		capped[0] -= 'a' - 'A'
		if !try(capped, label("capitalize")) {
			return
		}
	}

	for _, s := range swaps {
		if bytes.IndexByte(word, s.from) < 0 {
			continue
		}
		m.buf = append(m.buf[:0], word...)
		swapByte(m.buf, s.from, s.to)
		if !try(m.buf, func() string { return "swap " + string(s.from) + "→" + string(s.to) }) {
			return
		}
	}

	swapped := swapAll(append(m.bases[2][:0], word...))
	m.bases[2] = swapped
	hasSwap := !bytes.Equal(swapped, word)
	cappedSwap := swapAll(append(m.bases[3][:0], capped...))
	m.bases[3] = cappedSwap
	// Only new when both steps changed something.
	hasBoth := hasCap && hasSwap && !bytes.Equal(cappedSwap, capped)
	if hasSwap && !try(swapped, label("all swaps")) {
		return
	}
	if hasBoth && !try(cappedSwap, label("capitalize + all swaps")) {
		return
	}

	bases := []struct {
		text []byte
		name string
		use  bool
	}{
		{word, "", true},
		{capped, "capitalize + ", hasCap},
		{swapped, "all swaps + ", hasSwap},
		{cappedSwap, "capitalize + all swaps + ", hasBoth},
	}
	for _, b := range bases {
		if !b.use {
			continue
		}
		for _, s := range suffixes {
			m.buf = append(append(m.buf[:0], b.text...), s.text...)
			if !try(m.buf, func() string { return b.name + s.name }) {
				return
			}
		}
	}
}

func swapByte(b []byte, from, to byte) {
	for i := range b {
		if b[i] == from {
			b[i] = to
		}
	}
}

func swapAll(b []byte) []byte {
	for _, s := range swaps {
		if s.all {
			swapByte(b, s.from, s.to)
		}
	}
	return b
}
