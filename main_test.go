package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

const (
	md5Monkey  = "d0763edaa9d9bd2a9516280e9044d885" // monkey
	ntlmPass   = "8846f7eaee8fb117ad06bdd830b7586c" // password
	md5Missing = "00000000000000000000000000000000"
)

func runCLI(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errb, func() (context.Context, context.CancelFunc) {
		return context.WithCancel(context.Background())
	})
	return code, out.String(), errb.String()
}

func write(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExitCodes(t *testing.T) {
	words := write(t, "monkey\npassword\n")
	for _, c := range []struct {
		name, stdin string
		want        int
		args        []string
	}{
		{"all found", "", 0, []string{"-w", words, md5Monkey}},
		{"some missing", "", 1, []string{"-w", words, md5Monkey, md5Missing}},
		{"empty wordlist", "", 1, []string{"-w", write(t, ""), md5Monkey}},
		{"wordlist on stdin", "monkey\n", 0, []string{"-w", "-", md5Monkey}},
		{"hashes on stdin", md5Monkey + "\n", 0, []string{"-w", words, "-f", "-"}},
		{"version", "", 0, []string{"--version"}},
		{"help", "", 0, []string{"-h"}},
		{"no wordlist", "", 2, []string{md5Monkey}},
		{"no hashes", "", 2, []string{"-w", words}},
		{"empty hash file", "", 2, []string{"-w", words, "-f", write(t, "\n \n")}},
		{"both sources", "", 2, []string{"-w", words, "-f", words, md5Monkey}},
		{"both stdin", "", 2, []string{"-w", "-", "-f", "-"}},
		{"missing wordlist", "", 2, []string{"-w", "/nonexistent", md5Monkey}},
		{"directory wordlist", "", 2, []string{"-w", t.TempDir(), md5Monkey}},
		{"missing hash file", "", 2, []string{"-w", words, "-f", "/nonexistent"}},
		{"bad type", "", 2, []string{"-w", words, "-t", "bcrypt", md5Monkey}},
		{"wrong type", "", 2, []string{"-w", words, "-t", "sha1", md5Monkey}},
		{"bad workers", "", 2, []string{"-w", words, "-workers", "0", md5Monkey}},
		{"bad flag", "", 2, []string{"--nope"}},
	} {
		if code, _, errText := runCLI(t, c.stdin, c.args...); code != c.want {
			t.Errorf("%s: exit %d, want %d (%s)", c.name, code, c.want, errText)
		}
	}
}

func TestBrokenHashesAreReportedNotEchoed(t *testing.T) {
	hashes := write(t, "\ufeffnot-a-hash-SECRET\n"+md5Monkey+"\r\n"+strings.Repeat("a", 3<<20)+"\n\x00\x1b[2J\n")
	code, out, errText := runCLI(t, "", "-w", write(t, "monkey\n"), "-f", hashes)
	if code != 2 || !strings.Contains(out, "1 of 1 found") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{"line 1:", "line 3: longer than", "line 4:"} {
		if !strings.Contains(errText, want) {
			t.Errorf("stderr misses %q: %s", want, errText)
		}
	}
	if strings.Contains(errText, "SECRET") || strings.Contains(errText, "\x1b") {
		t.Errorf("stderr echoes input: %q", errText)
	}
}

func TestTextOutput(t *testing.T) {
	code, out, _ := runCLI(t, "", "-w", write(t, "monkey\n"), md5Monkey, md5Missing)
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"assuming MD5 (-t ntlm to change)", "▶ d0763eda…d885  MD5      monkey", "as is", "not found", "1 of 2 found"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("escape codes in piped output")
	}
	_, out, _ = runCLI(t, "", "-w", write(t, "password\n"), "-t", "ntlm", ntlmPass)
	if strings.Contains(out, "assuming") || !strings.Contains(out, "NTLM") {
		t.Errorf("forced type:\n%s", out)
	}
}

func TestShow(t *testing.T) {
	for in, want := range map[string]string{
		"hunter2": "hunter2", "naïve": "naïve", "two words": "two words",
		"": "$HEX[]", " a": "$HEX[2061]", "\x1b[2J": "$HEX[1b5b324a]", "\xff": "$HEX[ff]", "$HEX[x]": "$HEX[244845585b785d]",
	} {
		if got := show([]byte(in)); got != want {
			t.Errorf("show(%q) = %q, want %q", in, got, want)
		}
	}
	if count(1234567) != "1,234,567" || count(12) != "12" {
		t.Error("count")
	}
}

func TestColor(t *testing.T) {
	s := style{color: true}
	if s.paint(ansiOrange, "x") != "\x1b[1;38;5;208mx\x1b[0m" {
		t.Error("orange")
	}
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	if useColor(null, false) || useColor(&bytes.Buffer{}, false) {
		t.Error("colour without a terminal")
	}
}

func TestJSON(t *testing.T) {
	words := write(t, "monkey\n\xffbin\n")
	bin := "6b0d7b1c2b7a0b1f0f2f4b1a2c3d4e5f" // nothing hashes to this
	code, out, _ := runCLI(t, "", "--json", "-w", words, md5Monkey, bin)
	var r jsonReport
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	if code != 1 || r.Total != 2 || r.Found != 1 || *r.Results[0].Password != "monkey" || r.Results[0].Rule != "as is" ||
		!r.Results[0].Assumed || r.Results[0].AlsoFits[0] != "NTLM" || r.Results[1].Found || r.Results[1].Password != nil {
		t.Errorf("exit %d\n%s", code, out)
	}
}

// Builds the binary and sends it a real Ctrl+C in the middle of a run.
func TestCtrlCKeepsPartialResults(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "pc")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	cmd := exec.Command(bin, "--json", "-w", "-", md5Monkey, md5Missing)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	in.Write([]byte("monkey\n"))
	time.Sleep(500 * time.Millisecond) // the pipe stays open
	cmd.Process.Signal(os.Interrupt)
	cmd.Wait()
	var r jsonReport
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatalf("%v\n%s\n%s", err, out.String(), errb.String())
	}
	if cmd.ProcessState.ExitCode() != 1 || !r.Interrupted || r.Complete || r.Found != 1 {
		t.Errorf("exit %d\n%s", cmd.ProcessState.ExitCode(), out.String())
	}
}

// A wordlist that fails partway must not look like a finished run.
func TestJSONWordlistReadError(t *testing.T) {
	var out, errb bytes.Buffer
	stdin := io.MultiReader(strings.NewReader("monkey\n"), iotest.ErrReader(errors.New("disk gone")))
	code := run([]string{"--json", "-w", "-", md5Monkey, md5Missing}, stdin, &out, &errb,
		func() (context.Context, context.CancelFunc) { return context.WithCancel(context.Background()) })
	var r map[string]any
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if code != 2 || r["complete"] != false || r["error"] != "reading the wordlist: disk gone" || r["found"] != 1.0 {
		t.Errorf("exit %d\n%s", code, out.String())
	}
}

func TestJSONComplete(t *testing.T) {
	_, out, _ := runCLI(t, "", "--json", "-w", write(t, "monkey\n"), md5Missing)
	var r map[string]any
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	if _, has := r["error"]; has || r["complete"] != true {
		t.Errorf("%s", out)
	}
}

// Characters that are "printable" to Unicode but leave nothing on screen.
func TestShowBlankLooking(t *testing.T) {
	for _, in := range []string{
		"\u2800", "\u2800\u2800\u2800", "pass\u2800", "\u3164", "\u115f", "\u1160", "\uffa0",
		"\u034f", "\u17b4", "\ufe0f", "\U000e0100", "\U0001d159",
	} {
		if got, want := show([]byte(in)), "$HEX["+hex.EncodeToString([]byte(in))+"]"; got != want {
			t.Errorf("show(%+q) = %q, want %q", in, got, want)
		}
	}
}
