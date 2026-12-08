package alert

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"
)

const maxLineBytes = 64 << 10

// openFeed refuses a symbolic link or special file in place of a log, and never
// blocks on a FIFO.
func openFeed(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", path)
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

// Follow calls handle for every line appended to path after the call starts.
// It reopens the file after truncation or replacement.
func Follow(ctx context.Context, path string, interval time.Duration, ready func(), handle func([]byte)) error {
	file, err := openFeed(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	offset, err := file.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	if ready != nil {
		ready()
	}
	reader := bufio.NewReaderSize(file, maxLineBytes)
	oversized := false
	var pending []byte
	for {
		chunk, err := reader.ReadSlice('\n')
		offset += int64(len(chunk))
		switch {
		case err == nil:
			if !oversized && len(pending)+len(chunk) <= maxLineBytes {
				handle(append(pending, chunk...))
			}
			pending, oversized = nil, false
			continue
		case errors.Is(err, bufio.ErrBufferFull):
			pending, oversized = nil, true
			continue
		case !errors.Is(err, io.EOF):
			return err
		}
		if len(pending)+len(chunk) > maxLineBytes {
			pending, oversized = nil, true
		} else {
			pending = append(pending, chunk...)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
		current, err := os.Stat(path)
		if err != nil {
			continue
		}
		opened, err := file.Stat()
		if err != nil {
			return err
		}
		if !os.SameFile(current, opened) || current.Size() < offset {
			next, err := openFeed(path)
			if err != nil {
				continue
			}
			_ = file.Close()
			file, offset, pending, oversized = next, 0, nil, false
			reader.Reset(file)
		}
	}
}

// Keep follows path until ctx ends, retrying after a failure with a growing
// delay so that one unavailable feed never stops the other alerts.
func Keep(ctx context.Context, path string, interval time.Duration, failed func(error), handle func([]byte)) {
	delay, last := interval, ""
	for ctx.Err() == nil {
		err := Follow(ctx, path, interval, func() { delay, last = interval, "" }, handle)
		if err == nil {
			return
		}
		if err.Error() != last {
			last = err.Error()
			failed(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(delay*2, time.Minute)
	}
}
