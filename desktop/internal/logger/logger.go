package logger

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	maxMemoryEntries = 300
	maxLogFileBytes  = 512 * 1024
)

// Entry represents a single log line shown in the UI and written to disk.
type Entry struct {
	Time    string `json:"time"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

// Logger keeps an in-memory ring buffer, writes rotating log files, and notifies listeners.
type Logger struct {
	mu       sync.Mutex
	entries  []Entry
	logPath  string
	logDir   string
	listener func(Entry)
}

// New creates a Logger storing logs under logDir (if non-empty).
func New(logDir string) *Logger {
	l := &Logger{
		entries: make([]Entry, 0, maxMemoryEntries),
		logDir:  logDir,
	}
	if logDir != "" {
		if err := os.MkdirAll(logDir, 0o755); err == nil {
			l.logPath = filepath.Join(logDir, "uu-hdu-proxy.log")
		}
	}
	return l
}

// SetListener registers a callback invoked asynchronously on each new log entry.
func (l *Logger) SetListener(fn func(Entry)) {
	l.mu.Lock()
	l.listener = fn
	l.mu.Unlock()
}

// LogDir returns the directory containing log files.
func (l *Logger) LogDir() string {
	return l.logDir
}

// Info logs an informational message.
func (l *Logger) Info(format string, args ...any) {
	l.add("INFO", fmt.Sprintf(format, args...))
}

// Warn logs a warning message.
func (l *Logger) Warn(format string, args ...any) {
	l.add("WARN", fmt.Sprintf(format, args...))
}

// Error logs an error message.
func (l *Logger) Error(format string, args ...any) {
	l.add("ERROR", fmt.Sprintf(format, args...))
}

// Entries returns a copy of all buffered log entries.
func (l *Logger) Entries() []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Entry, len(l.entries))
	copy(out, l.entries)
	return out
}

// Clear empties the in-memory log buffer.
func (l *Logger) Clear() {
	l.mu.Lock()
	l.entries = l.entries[:0]
	l.mu.Unlock()
}

func (l *Logger) add(level, message string) {
	now := time.Now()
	entry := Entry{
		Time:    now.Format("15:04:05"),
		Level:   level,
		Message: message,
	}
	line := fmt.Sprintf("%s %s %s\n", now.Format("2006-01-02 15:04:05"), level, message)

	l.mu.Lock()
	if len(l.entries) >= maxMemoryEntries {
		copy(l.entries, l.entries[1:])
		l.entries[len(l.entries)-1] = entry
	} else {
		l.entries = append(l.entries, entry)
	}
	l.appendToFileLocked(line)
	listener := l.listener
	l.mu.Unlock()

	if listener != nil {
		listener(entry)
	}
}

func (l *Logger) appendToFileLocked(line string) {
	if l.logPath == "" {
		return
	}
	if info, err := os.Stat(l.logPath); err == nil && info.Size() >= maxLogFileBytes {
		_ = os.Remove(l.logPath + ".2")
		_ = os.Rename(l.logPath+".1", l.logPath+".2")
		_ = os.Rename(l.logPath, l.logPath+".1")
	}
	f, err := os.OpenFile(l.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	_, _ = f.WriteString(line)
	_ = f.Close()
}
