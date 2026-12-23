package main

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"unicode/utf8"
)

// jsonResult is one hash. password is left out when nothing matched; a password
// that is not valid UTF-8 comes as password_hex.
type jsonResult struct {
	Hash        string   `json:"hash"`
	N           int      `json:"n"` // line number with -f, else argument number
	Algorithm   string   `json:"algorithm"`
	Assumed     bool     `json:"assumed"`
	AlsoFits    []string `json:"also_fits,omitempty"`
	Found       bool     `json:"found"`
	Password    *string  `json:"password,omitempty"`
	PasswordHex string   `json:"password_hex,omitempty"`
	Rule        string   `json:"rule,omitempty"`
}

type jsonReport struct {
	Results     []jsonResult `json:"results"`
	Found       int          `json:"found"`
	Total       int          `json:"total"`
	Words       int64        `json:"words"`
	Candidates  int64        `json:"candidates"`
	Skipped     int64        `json:"skipped_words"`
	Seconds     float64      `json:"seconds"`
	Interrupted bool         `json:"interrupted"`
	// Complete is false when the search stopped early, on an error or Ctrl+C.
	Complete bool   `json:"complete"`
	Error    string `json:"error,omitempty"`
}

func writeJSON(w io.Writer, r report, _ style) error {
	out := jsonReport{
		Results: []jsonResult{}, Found: r.found, Total: len(r.targets), Words: r.words,
		Candidates: r.candidates, Skipped: r.skipped, Seconds: r.elapsed.Seconds(), Interrupted: r.interrupted,
		Complete: r.err == "" && !r.interrupted, Error: r.err,
	}
	for i, t := range r.targets {
		j := jsonResult{Hash: t.text, N: t.n, Algorithm: t.Algorithm.String(), Assumed: t.Assumed}
		for _, a := range t.AlsoFits {
			j.AlsoFits = append(j.AlsoFits, a.String())
		}
		if m := r.matches[i]; m != nil {
			j.Found, j.Rule = true, m.Rule
			if utf8.Valid(m.Password) {
				p := string(m.Password)
				j.Password = &p
			} else {
				j.PasswordHex = hex.EncodeToString(m.Password)
			}
		}
		out.Results = append(out.Results, j)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}
