package main

import (
	"io"
	"log/slog"
	"os"

	"gopkg.in/natefinch/lumberjack.v2"
)

// Log file rotation limits.
const (
	logMaxSizeMB  = 100
	logMaxBackups = 10
)

// newLogger returns a JSON logger that writes to stdout and, if path is set,
// also to a size-rotated file. Call the returned function on exit to close
// the file.
func newLogger(path string) (*slog.Logger, func() error) {
	if path == "" {
		return slog.New(slog.NewJSONHandler(os.Stdout, nil)), func() error { return nil }
	}
	file := &lumberjack.Logger{
		Filename:   path,
		MaxSize:    logMaxSizeMB,
		MaxBackups: logMaxBackups,
		Compress:   true,
	}
	w := io.MultiWriter(os.Stdout, file)
	return slog.New(slog.NewJSONHandler(w, nil)), file.Close
}
