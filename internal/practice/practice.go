//go:build practice && !secure

// Package practice is the practice mode of the vulnerable build: a page at
// /practice that lists the cases with three levels of hints and marks the
// ones a visitor has exploited. It notices an exploit from what the
// application answers (canary values planted where only the flaw leads)
// or from the state the request left behind, so the application code
// carries no hooks. It is not part of the exported scan trees.
package practice

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/app"
)

//go:embed catalog.json
var catalogJSON []byte

//go:embed page.html
var page []byte

func init() { app.RegisterExtension(install) }

type hints struct {
	Vague    string `json:"vague"`
	Concrete string `json:"concrete"`
	Solution string `json:"solution"`
}

type entry struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	OWASP      []string `json:"owasp"`
	Difficulty string   `json:"difficulty"`
	Hints      hints    `json:"hints"`
	SinkFile   string   `json:"sinkFile,omitempty"`
}

type module struct {
	cfg     app.Config
	next    http.Handler
	catalog []entry
	rules   []rule

	mu     sync.Mutex
	solved map[string]time.Time
	// signInErrors collects the distinct sign-in rejections (AUTH-01).
	signInErrors map[string]bool
	resetToken   string
}

// install turns practice mode on if GBX_PRACTICE=1. Without it the build
// behaves exactly like the scanned trees: no routes, no watching, no data.
func install(cfg app.Config, a *app.App) error {
	if os.Getenv("GBX_PRACTICE") != "1" {
		return nil
	}
	m := &module{cfg: cfg, next: a.Handler, solved: map[string]time.Time{}, signInErrors: map[string]bool{}}
	// The reset deletes all data; it needs a token that only the person who
	// started the server sees, so that a crawler or scanner cannot call it.
	m.resetToken = os.Getenv("GBX_PRACTICE_TOKEN")
	if m.resetToken == "" {
		m.resetToken = rand.Text()
	}
	if err := json.Unmarshal(catalogJSON, &m.catalog); err != nil {
		return fmt.Errorf("practice catalogue: %w", err)
	}
	m.rules = rules()
	known := map[string]bool{}
	for _, e := range m.catalog {
		known[e.ID] = true
	}
	for _, r := range m.rules {
		if !known[r.id] {
			return fmt.Errorf("practice rule for unknown case %s", r.id)
		}
	}
	if err := m.plant(context.Background()); err != nil {
		return fmt.Errorf("practice data: %w", err)
	}
	a.Handler = m
	fmt.Fprintf(os.Stderr, "\n  Practice mode: open %s/practice\n  Reset token (asked once by the page): %s\n\n", cfg.BaseURL, m.resetToken)
	return nil
}

// flag is the canary value of a case: stable for one signing key.
func (m *module) flag(id string) string {
	mac := hmac.New(sha256.New, m.cfg.Key)
	mac.Write([]byte("practice/" + id))
	return "gbx{" + hex.EncodeToString(mac.Sum(nil))[:24] + "}"
}

func (m *module) markSolved(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.solved[id]; !ok {
		m.solved[id] = time.Now().UTC()
		slog.Info("practice: case solved", "case", id)
	}
}

func (m *module) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch p := r.URL.Path; {
	case p == "/practice" || p == "/practice/":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'")
		_, _ = w.Write(page)
		return
	case strings.HasPrefix(p, "/practice/api/"):
		m.api(w, r)
		return
	case p == metadataPath:
		m.metadata(w, r)
		return
	}
	m.watch(w, r)
}

type caseState struct {
	entry
	Solved *time.Time `json:"solved,omitempty"`
}

func (m *module) api(w http.ResponseWriter, r *http.Request) {
	op := strings.TrimPrefix(r.URL.Path, "/practice/api/")
	if r.Method == http.MethodGet && op == "state" {
		m.mu.Lock()
		out := make([]caseState, 0, len(m.catalog))
		for _, e := range m.catalog {
			s := caseState{entry: e}
			s.SinkFile = ""
			if t, ok := m.solved[e.ID]; ok {
				s.Solved = &t
			}
			out = append(out, s)
		}
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"cases": out})
		return
	}
	// The state-changing calls take JSON only, so that a cross-site form
	// cannot send them.
	if r.Method != http.MethodPost || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST application/json"})
		return
	}
	var in struct {
		ID     string   `json:"id"`
		File   string   `json:"file"`
		Solved []string `json:"solved"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	switch op {
	case "answer":
		// For the cases that are found by reading the code, the answer
		// is the file with the flaw.
		for _, e := range m.catalog {
			if e.ID == in.ID {
				ok := e.SinkFile != "" && path.Clean(strings.TrimPrefix(strings.TrimSpace(in.File), "/")) == e.SinkFile
				if ok {
					m.markSolved(e.ID)
				}
				writeJSON(w, http.StatusOK, map[string]bool{"correct": ok})
				return
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such case"})
	case "import":
		for _, id := range in.Solved {
			for _, e := range m.catalog {
				if e.ID == id {
					m.markSolved(id)
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]int{"solved": len(m.solved)})
	case "reset":
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Practice-Token")), []byte(m.resetToken)) != 1 {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "wrong reset token; the server printed it at start"})
			return
		}
		if err := m.reset(r.Context()); err != nil {
			slog.ErrorContext(r.Context(), "practice reset", "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "reset failed, see the server log"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "reset"})
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
