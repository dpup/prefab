// Package logtest provides a logging.Logger that records what is logged, for
// tests that assert on log output.
package logtest

import (
	"fmt"
	"strings"
	"sync"

	"github.com/dpup/prefab/logging"
)

// Entry is one recorded log call.
type Entry struct {
	Level string
	// Text is the message followed by " key=value" for each field, including
	// the fields attached with With or logging.Track.
	Text string
}

// Recorder collects the entries logged through the loggers it hands out.
type Recorder struct {
	mu      sync.Mutex
	entries []Entry
}

// New returns an empty Recorder.
func New() *Recorder {
	return &Recorder{}
}

// Logger returns a logger that records into r.
func (r *Recorder) Logger() logging.Logger {
	return &logger{r: r}
}

// Entries returns a copy of everything recorded so far.
func (r *Recorder) Entries() []Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Entry(nil), r.entries...)
}

// Level returns the text of the entries recorded at level ("warn", "info"...).
func (r *Recorder) Level(level string) []string {
	var out []string
	for _, e := range r.Entries() {
		if e.Level == level {
			out = append(out, e.Text)
		}
	}
	return out
}

// String returns every entry, one per line.
func (r *Recorder) String() string {
	var sb strings.Builder
	for _, e := range r.Entries() {
		sb.WriteString(e.Level + ": " + e.Text + "\n")
	}
	return sb.String()
}

type logger struct {
	r      *Recorder
	fields []any
}

func (l *logger) add(level, msg string, fields ...any) {
	all := append(append([]any(nil), l.fields...), fields...)
	var sb strings.Builder
	sb.WriteString(msg)
	for i := 0; i < len(all); i += 2 {
		if i+1 < len(all) {
			fmt.Fprintf(&sb, " %v=%v", all[i], all[i+1])
		} else {
			fmt.Fprintf(&sb, " %v", all[i])
		}
	}
	msg = sb.String()
	l.r.mu.Lock()
	defer l.r.mu.Unlock()
	l.r.entries = append(l.r.entries, Entry{Level: level, Text: msg})
}

func (l *logger) Debug(args ...any)              { l.add("debug", fmt.Sprint(args...)) }
func (l *logger) Debugw(msg string, kv ...any)   { l.add("debug", msg, kv...) }
func (l *logger) Debugf(msg string, args ...any) { l.add("debug", fmt.Sprintf(msg, args...)) }
func (l *logger) Info(args ...any)               { l.add("info", fmt.Sprint(args...)) }
func (l *logger) Infow(msg string, kv ...any)    { l.add("info", msg, kv...) }
func (l *logger) Infof(msg string, args ...any)  { l.add("info", fmt.Sprintf(msg, args...)) }
func (l *logger) Warn(args ...any)               { l.add("warn", fmt.Sprint(args...)) }
func (l *logger) Warnw(msg string, kv ...any)    { l.add("warn", msg, kv...) }
func (l *logger) Warnf(msg string, args ...any)  { l.add("warn", fmt.Sprintf(msg, args...)) }
func (l *logger) Error(args ...any)              { l.add("error", fmt.Sprint(args...)) }
func (l *logger) Errorw(msg string, kv ...any)   { l.add("error", msg, kv...) }
func (l *logger) Errorf(msg string, args ...any) { l.add("error", fmt.Sprintf(msg, args...)) }
func (l *logger) Panic(args ...any)              { l.add("panic", fmt.Sprint(args...)) }
func (l *logger) Panicw(msg string, kv ...any)   { l.add("panic", msg, kv...) }
func (l *logger) Panicf(msg string, args ...any) { l.add("panic", fmt.Sprintf(msg, args...)) }
func (l *logger) Fatal(args ...any)              { l.add("fatal", fmt.Sprint(args...)) }
func (l *logger) Fatalw(msg string, kv ...any)   { l.add("fatal", msg, kv...) }
func (l *logger) Fatalf(msg string, args ...any) { l.add("fatal", fmt.Sprintf(msg, args...)) }
func (l *logger) Named(string) logging.Logger    { return l }
func (l *logger) With(k string, v any) logging.Logger {
	return &logger{r: l.r, fields: append(append([]any(nil), l.fields...), k, v)}
}
