package crack

import (
	"bufio"
	"bytes"
	"io"
)

var byteOrderMark = []byte("\ufeff")

// Lines reads r one line at a time. fn gets each line without its "\n" or
// "\r\n", with nothing else trimmed, and returns false to stop. The slice is
// only valid during the call. A line over max bytes is never held in full:
// tooLong gets its number and reading carries on. more reports whether further
// input is already buffered.
func Lines(r io.Reader, max int, fn func(n int, line []byte, more bool) bool, tooLong func(n int)) error {
	br := bufio.NewReaderSize(r, 64*1024)
	var line []byte
	for n := 1; ; n++ {
		line = line[:0]
		long := false
		var chunk []byte
		var err error
		for {
			chunk, err = br.ReadSlice('\n')
			if !long {
				line = append(line, chunk...)
				long = len(line) > max+len(byteOrderMark)+len("\r\n")
			}
			if err != bufio.ErrBufferFull {
				break
			}
		}
		if err != nil && err != io.EOF {
			return err
		}
		if err == io.EOF && len(line) == 0 && !long {
			return nil
		}
		body := bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
		if n == 1 {
			body = bytes.TrimPrefix(body, byteOrderMark)
		}
		if long || len(body) > max {
			tooLong(n)
		} else if !fn(n, body, br.Buffered() > 0) {
			return nil
		}
		if err == io.EOF {
			return nil
		}
	}
}
