package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/zxndmxn/password-cracker/crack"
)

var version = "0.0.0-dev"

const usage = `password-cracker: recover weak passwords from hashes with a wordlist.

For learning and authorized audits only. Works offline on hashes you give it.

Usage:
  password-cracker [flags] -w words.txt hash [hash ...]
  password-cracker [flags] -w words.txt -f hashes.txt
  cat words.txt | password-cracker [flags] -w - -f hashes.txt

Flags must come before the hashes.

Flags:
`

const (
	maxHashLine = 1024
	maxHashes   = 100_000
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, interruptible))
}

// interruptible cancels on Ctrl+C. It is installed only once the run starts,
// since before that there is nothing to save. The signals are handed back after
// the first one, so a second Ctrl+C kills.
func interruptible() (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)
	return ctx, stop
}

// target is a parsed hash and where it came from.
type target struct {
	crack.Target
	text string
	n    int // line or argument number
}

// buildVersion falls back to the module version, so "go install ...@v1.2.3"
// reports it without -ldflags.
func buildVersion() string {
	if version == "0.0.0-dev" {
		if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			return bi.Main.Version
		}
	}
	return version
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, newContext func() (context.Context, context.CancelFunc)) int {
	fs := flag.NewFlagSet("password-cracker", flag.ContinueOnError)
	fs.SetOutput(stderr)
	wordlist := fs.String("w", "", "wordlist `file` (use - for stdin)")
	file := fs.String("f", "", "read hashes from `file`, one per line (use - for stdin)")
	typ := fs.String("t", "", "hash `type`: md5, ntlm, sha1 or sha256 (default: from the length)")
	workers := fs.Int("workers", runtime.NumCPU(), "worker `count`")
	noRules := fs.Bool("no-rules", false, "try the words as they are, without rules")
	asJSON := fs.Bool("json", false, "print results as one JSON object")
	noColor := fs.Bool("no-color", false, "never colour the output (NO_COLOR also works)")
	showVersion := fs.Bool("version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, "password-cracker", buildVersion())
		return 0
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "password-cracker: "+format+"\n", a...)
		return 2
	}

	switch {
	case *wordlist == "":
		return fail("no wordlist (give -w file, or -w - for stdin)")
	case *file != "" && fs.NArg() > 0:
		return fail("give hashes as arguments or with -f, not both")
	case *file == "" && fs.NArg() == 0:
		return fail("no hashes (give them as arguments or with -f)")
	case *file == "-" && *wordlist == "-":
		return fail("stdin can hold the hashes or the wordlist, not both")
	case *workers < 1 || *workers > 1024:
		return fail("-workers must be from 1 to 1024")
	}
	var forced *crack.Algorithm
	if *typ != "" {
		a, err := crack.ParseAlgorithm(*typ)
		if err != nil {
			return fail("%v", err)
		}
		forced = &a
	}

	targets, bad, err := readTargets(fs.Args(), *file, stdin, forced, stderr)
	if err != nil {
		return fail("%v", err)
	}
	if len(targets) == 0 {
		return fail("no usable hashes")
	}

	words, size := stdin, int64(0)
	if *wordlist != "-" {
		f, err := os.Open(*wordlist)
		if err != nil {
			return fail("%v", err)
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return fail("%v", err)
		}
		if st.IsDir() {
			return fail("%s is a directory", *wordlist)
		}
		if st.Mode().IsRegular() {
			size = st.Size()
		}
		words = f
	}
	counted := &countingReader{r: words}

	st := style{color: useColor(stdout, *noColor)}
	plain := make([]crack.Target, len(targets))
	for i, t := range targets {
		plain[i] = t.Target
	}

	ctx, stop := newContext()
	defer stop()
	var stats crack.Stats
	start := time.Now()
	progress := startProgress(stderr, style{color: useColor(stderr, *noColor)}, &stats, counted, size, unique(targets))
	matches, readErr := crack.Run(ctx, plain, counted, crack.Options{Workers: *workers, Rules: !*noRules}, &stats)
	progress.stop()

	rep := report{
		targets: targets, matches: matches,
		words: stats.Words.Load(), candidates: stats.Candidates.Load(), skipped: stats.Skipped.Load(),
		elapsed: time.Since(start),
	}
	for _, m := range matches {
		if m != nil {
			rep.found++
		}
	}
	rep.interrupted = ctx.Err() != nil && rep.found < len(targets)
	// Once everything is found nothing is left to search, so a read error that
	// raced with the last match changes nothing.
	if readErr != nil && rep.found < len(targets) {
		rep.err = "reading the wordlist: " + readErr.Error()
	}

	if rep.skipped > 0 {
		fmt.Fprintf(stderr, "password-cracker: skipped %s longer than %d bytes\n", plural(rep.skipped, "word"), crack.MaxWord)
	}
	if rep.interrupted {
		fmt.Fprintln(stderr, "password-cracker: interrupted, showing partial results")
	}
	write := writeText
	if *asJSON {
		write = writeJSON
	}
	if err := write(stdout, rep, st); err != nil {
		return fail("%v", err)
	}
	switch {
	case rep.err != "":
		return fail("%s", rep.err)
	case bad > 0:
		return 2
	case rep.found < len(targets):
		return 1
	}
	return 0
}

// readTargets parses the hashes. A broken one is reported by position, never
// echoed, and counted in bad.
func readTargets(args []string, file string, stdin io.Reader, forced *crack.Algorithm, stderr io.Writer) (targets []target, bad int, err error) {
	unit := "arg"
	full := false
	complain := func(n int, why string) {
		bad++
		if bad <= 20 {
			fmt.Fprintf(stderr, "password-cracker: %s %d: %s\n", unit, n, why)
		}
	}
	add := func(n int, s string) bool {
		s = strings.TrimSpace(s)
		if s == "" {
			return true
		}
		if len(targets) == maxHashes {
			full = true
			return false
		}
		t, err := crack.Parse(s, forced)
		if err != nil {
			complain(n, err.Error())
			return true
		}
		targets = append(targets, target{t, s, n})
		return true
	}

	if file == "" {
		for i, a := range args {
			if !add(i+1, a) {
				break
			}
		}
	} else {
		unit = "line"
		src := stdin
		if file != "-" {
			f, err := os.Open(file)
			if err != nil {
				return nil, 0, err
			}
			defer f.Close()
			src = f
		}
		err = crack.Lines(src, maxHashLine,
			func(n int, line []byte, _ bool) bool { return add(n, string(line)) },
			func(n int) { complain(n, fmt.Sprintf("longer than %d bytes", maxHashLine)) })
		if err != nil {
			return nil, 0, err
		}
	}
	if full {
		return nil, 0, fmt.Errorf("more than %d hashes; split the file", maxHashes)
	}
	if bad > 20 {
		fmt.Fprintf(stderr, "password-cracker: %d more broken %ss not listed\n", bad-20, unit)
	}
	return targets, bad, nil
}

func unique(targets []target) int {
	seen := map[string]bool{}
	for _, t := range targets {
		seen[t.Algorithm.String()+strings.ToLower(t.text)] = true
	}
	return len(seen)
}
