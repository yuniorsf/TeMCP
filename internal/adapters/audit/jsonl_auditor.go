// Package audit is the adapter that implements driven.AuditLogger using an
// append-only JSONL file with a SHA-256 hash chain for tamper evidence.
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/yuniorsf/temcp/internal/ports/for-driven"
)

// JSONLAuditor implements driven.AuditLogger.
type JSONLAuditor struct {
	mu           sync.Mutex
	w            io.WriteCloser
	checksumPath string
	lastHash     string
	slog         *slog.Logger
}

// wire struct mirrors driven.AuditEvent plus the chain fields.
type wireEntry struct {
	Timestamp time.Time      `json:"timestamp"`
	TraceID   string         `json:"trace_id"`
	PrevHash  string         `json:"prev_hash"`
	UserID    string         `json:"user_id"`
	Action    string         `json:"action"`
	Resource  string         `json:"resource"`
	Outcome   string         `json:"outcome"`
	ClientIP  string         `json:"client_ip,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
}

// New opens (or creates) the append-only log file.
func New(logPath, checksumPath string, log *slog.Logger) (*JSONLAuditor, error) {
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit adapter: open %q: %w", logPath, err)
	}
	return &JSONLAuditor{
		w:            f,
		checksumPath: checksumPath,
		lastHash:     loadChecksum(checksumPath),
		slog:         log,
	}, nil
}

// Log implements driven.AuditLogger.
func (a *JSONLAuditor) Log(_ context.Context, ev driven.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	entry := wireEntry{
		Timestamp: time.Now().UTC(),
		TraceID:   ev.TraceID,
		PrevHash:  a.lastHash,
		UserID:    ev.UserID,
		Action:    ev.Action,
		Resource:  ev.Resource,
		Outcome:   ev.Outcome,
		ClientIP:  ev.ClientIP,
		Details:   ev.Details,
	}

	data, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("audit adapter: marshal: %w", err)
	}
	line := append(data, '\n')

	h := sha256.New()
	h.Write([]byte(a.lastHash))
	h.Write(line)
	newHash := hex.EncodeToString(h.Sum(nil))

	if _, err := a.w.Write(line); err != nil {
		return fmt.Errorf("audit adapter: write: %w", err)
	}
	a.lastHash = newHash

	if err := os.WriteFile(a.checksumPath, []byte(newHash), 0o600); err != nil {
		a.slog.Warn("audit: failed to persist checksum", "err", err)
	}
	return nil
}

// Close flushes and closes the log file.
func (a *JSONLAuditor) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.w.Close()
}

// Verify replays the log and returns an error if the hash chain is broken.
func Verify(logPath, checksumPath string) error {
	data, err := os.ReadFile(logPath)
	if err != nil {
		return fmt.Errorf("audit verify: read %q: %w", logPath, err)
	}
	running := ""
	for i, line := range splitLines(data) {
		var e wireEntry
		if err := json.Unmarshal(line, &e); err != nil {
			return fmt.Errorf("audit verify: line %d: %w", i+1, err)
		}
		if e.PrevHash != running {
			return fmt.Errorf("audit verify: chain broken at line %d", i+1)
		}
		entry := append(line, '\n')
		h := sha256.New()
		h.Write([]byte(running))
		h.Write(entry)
		running = hex.EncodeToString(h.Sum(nil))
	}
	stored := loadChecksum(checksumPath)
	if stored != "" && stored != running {
		return fmt.Errorf("audit verify: checksum mismatch")
	}
	return nil
}

func loadChecksum(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

func splitLines(data []byte) [][]byte {
	var out [][]byte
	for len(data) > 0 {
		i := 0
		for i < len(data) && data[i] != '\n' {
			i++
		}
		if i > 0 {
			out = append(out, data[:i])
		}
		if i < len(data) {
			data = data[i+1:]
		} else {
			break
		}
	}
	return out
}
