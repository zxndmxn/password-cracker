package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/zxndmxn/password-cracker/crack"
)

const (
	ansiReset  = "\x1b[0m"
	ansiDim    = "\x1b[38;5;245m"
	ansiOrange = "\x1b[1;38;5;208m" // bold bright orange, the accent
)

type style struct{ color bool }

func (s style) paint(code, text string) string {
	if !s.color {
		return text
	}
	return code + text + ansiReset
}

// useColor is true only for a terminal, with NO_COLOR unset or empty and
// --no-color not given.
func useColor(w io.Writer, noColor bool) bool {
	return !noColor && os.Getenv("NO_COLOR") == "" && isTerminal(w)
}

type report struct {
	targets                    []target
	matches                    []*crack.Match
	found                      int
	words, candidates, skipped int64
	elapsed                    time.Duration
	interrupted                bool
	err                        string // the search stopped early because of it
}

// shorten keeps the first 8 and last 4 characters of a hash.
func shorten(s string) string {
	if len(s) <= 13 {
		return s
	}
	return s[:8] + "…" + s[len(s)-4:]
}

// show makes a password safe to print. Anything that could confuse the terminal
// or the reader is written as $HEX[..], the way hashcat does it.
func show(p []byte) string {
	s := string(p)
	plain := len(p) > 0 && utf8.Valid(p) && s == strings.TrimSpace(s) && !strings.HasPrefix(s, "$HEX[")
	for _, r := range s {
		plain = plain && unicode.IsPrint(r) && !looksBlank(r)
	}
	if plain {
		return s
	}
	return "$HEX[" + hex.EncodeToString(p) + "]"
}

// looksBlank reports runes Unicode calls printable that draw nothing: the empty
// braille cell, the empty musical notehead, Hangul fillers, variation selectors
// and other default-ignorable code points.
func looksBlank(r rune) bool {
	return r == '\u2800' || r == '\U0001d159' ||
		unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// count writes 1234567 as 1,234,567.
func count(n int64) string {
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func plural(n int64, noun string) string {
	if n != 1 {
		noun += "s"
	}
	return count(n) + " " + noun
}

func writeText(w io.Writer, r report, s style) error {
	var b bytes.Buffer

	// Say once which algorithm was assumed.
	for _, t := range r.targets {
		if t.Assumed {
			var others []string
			for _, a := range t.AlsoFits {
				others = append(others, a.String())
			}
			o := strings.Join(others, ", ")
			fmt.Fprintln(&b, s.paint(ansiDim, fmt.Sprintf("32 hex fits %s and %s: assuming %s (-t %s to change)",
				t.Algorithm, o, t.Algorithm, strings.ToLower(o))))
			break
		}
	}

	passW := len("not found")
	for _, m := range r.matches {
		if m != nil {
			passW = max(passW, min(32, utf8.RuneCountInString(show(m.Password))))
		}
	}
	for i, t := range r.targets {
		head := fmt.Sprintf("%-13s  %-7s", shorten(t.text), t.Algorithm)
		if m := r.matches[i]; m != nil {
			fmt.Fprintln(&b, s.paint(ansiOrange, fmt.Sprintf("▶ %s  %-*s", head, passW, show(m.Password)))+"   "+s.paint(ansiDim, m.Rule))
		} else {
			fmt.Fprintln(&b, s.paint(ansiDim, "  "+head+"  not found"))
		}
	}
	foot := fmt.Sprintf("%d of %d found · %s · %s · %.1fs",
		r.found, len(r.targets), plural(r.words, "word"), plural(r.candidates, "candidate"), r.elapsed.Seconds())
	if r.interrupted {
		foot += " · interrupted"
	}
	fmt.Fprintln(&b, foot)
	_, err := w.Write(b.Bytes())
	return err
}
