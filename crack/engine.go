package crack

import (
	"context"
	"io"
	"math"
	"sync"
	"sync/atomic"
)

// MaxWord is the longest wordlist line that is tried, in bytes.
const MaxWord = 256

const batchWords = 256

// Match is a recovered password.
type Match struct {
	Password []byte
	Rule     string
	line     int // wordlist line
	order    int // position of the rule for that word
}

// Stats are live counters, safe to read while Run is working.
type Stats struct {
	Words, Candidates, Skipped, Found atomic.Int64
}

// Options control a run.
type Options struct {
	Workers int
	Rules   bool
}

type key struct {
	a      Algorithm
	digest string
}

type batch struct {
	data  []byte
	ends  []int
	lines []int
}

type run struct {
	opt      Options
	stats    *Stats
	wanted   [algorithms]map[string]bool // read only once workers start
	total    int
	mu       sync.Mutex
	found    map[key]Match
	allFound chan struct{}
	lastLine atomic.Int64 // once everything is found, later words are pointless
}

// Run tries every word in words, with rules, against targets. It stops when all
// are found, the list ends or ctx is cancelled. The result has one entry per
// target, nil where nothing matched, and is filled in even when an error is
// returned. The match reported is the first in wordlist order, then rule order,
// whatever the worker count.
func Run(ctx context.Context, targets []Target, words io.Reader, opt Options, stats *Stats) ([]*Match, error) {
	r := &run{opt: opt, stats: stats, found: map[key]Match{}, allFound: make(chan struct{})}
	r.lastLine.Store(math.MaxInt64)
	for _, t := range targets {
		if r.wanted[t.Algorithm] == nil {
			r.wanted[t.Algorithm] = map[string]bool{}
		}
		if !r.wanted[t.Algorithm][t.digest] {
			r.wanted[t.Algorithm][t.digest] = true
			r.total++
		}
	}

	workers := max(opt.Workers, 1)
	queue := make(chan batch, workers*2)
	readErr := make(chan error, 1)
	stop, cancel := context.WithCancel(ctx)
	defer cancel()

	// The reader is not waited for: it may be blocked on a pipe that never ends.
	go func() {
		var b batch
		send := func() bool {
			select {
			case <-r.allFound:
				return false
			case <-stop.Done():
				return false
			default:
			}
			select {
			case queue <- b:
				b = batch{}
				return true
			case <-r.allFound:
			case <-stop.Done():
			}
			return false
		}
		err := Lines(words, MaxWord, func(n int, line []byte, more bool) bool {
			b.data = append(b.data, line...)
			b.ends = append(b.ends, len(b.data))
			b.lines = append(b.lines, n)
			if len(b.ends) < batchWords && more {
				return true
			}
			return send()
		}, func(int) { stats.Skipped.Add(1) })
		if len(b.ends) > 0 {
			send()
		}
		readErr <- err
		close(queue)
	}()

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.work(ctx, queue)
		}()
	}
	wg.Wait()

	var err error
	select {
	case err = <-readErr:
	default:
	}
	out := make([]*Match, len(targets))
	for i, t := range targets {
		if m, ok := r.found[key{t.Algorithm, t.digest}]; ok {
			out[i] = &m
		}
	}
	return out, err
}

func (r *run) work(ctx context.Context, queue <-chan batch) {
	var h hasher
	var m mangler
	do := func(b batch) {
		start := 0
		for i, end := range b.ends {
			word := b.data[start:end]
			start = end
			if ctx.Err() != nil || int64(b.lines[i]) > r.lastLine.Load() {
				return
			}
			r.word(&h, &m, b.lines[i], word)
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case b, ok := <-queue:
			if !ok {
				return
			}
			do(b)
		case <-r.allFound:
			// Finish what is queued: it may hold an earlier match.
			for {
				select {
				case b, ok := <-queue:
					if !ok {
						return
					}
					do(b)
				default:
					return
				}
			}
		}
	}
}

func (r *run) word(h *hasher, m *mangler, line int, word []byte) {
	order := 0
	m.each(word, r.opt.Rules, func(c []byte, rule func() string) bool {
		order++
		for a, want := range r.wanted {
			if want == nil {
				continue
			}
			d := h.digest(Algorithm(a), c)
			if want[string(d)] {
				r.record(key{Algorithm(a), string(d)}, Match{append([]byte{}, c...), rule(), line, order})
			}
		}
		return true
	})
	r.stats.Words.Add(1)
	r.stats.Candidates.Add(int64(order))
}

func (r *run) record(k key, m Match) {
	r.mu.Lock()
	defer r.mu.Unlock()
	old, ok := r.found[k]
	if ok && (old.line < m.line || old.line == m.line && old.order <= m.order) {
		return
	}
	r.found[k] = m
	if ok {
		return
	}
	r.stats.Found.Store(int64(len(r.found)))
	if len(r.found) == r.total {
		last := 0
		for _, f := range r.found {
			last = max(last, f.line)
		}
		r.lastLine.Store(int64(last))
		close(r.allFound)
	}
}
