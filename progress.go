package main

import (
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/zxndmxn/password-cracker/crack"
)

// isTerminal asks the kernel, so /dev/null does not count.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	var t syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&t)))
	return errno == 0
}

type countingReader struct {
	r io.Reader
	n atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

type progress struct {
	done chan struct{}
	wg   sync.WaitGroup
}

// startProgress redraws one line on w, only when w is a terminal.
func startProgress(w io.Writer, s style, stats *crack.Stats, read *countingReader, size int64, total int) *progress {
	p := &progress{done: make(chan struct{})}
	if !isTerminal(w) {
		return p
	}
	start := time.Now()
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		tick := time.NewTicker(200 * time.Millisecond)
		defer tick.Stop()
		drawn := false
		for {
			select {
			case <-p.done:
				if drawn {
					fmt.Fprintf(w, "\r%78s\r", "")
				}
				return
			case <-tick.C:
				el := time.Since(start)
				line := fmt.Sprintf("%d/%d found  %s words  %s/s  %s", stats.Found.Load(), total,
					count(stats.Words.Load()), count(int64(float64(stats.Candidates.Load())/el.Seconds())), el.Round(time.Second))
				if size > 0 {
					// Share of the file read, which runs slightly ahead of the workers.
					line += fmt.Sprintf("  %d%% read", min(100, read.n.Load()*100/size))
				}
				fmt.Fprintf(w, "\r%s", s.paint(ansiOrange, fmt.Sprintf("%-78s", line)))
				drawn = true
			}
		}
	}()
	return p
}

func (p *progress) stop() {
	close(p.done)
	p.wg.Wait()
}
