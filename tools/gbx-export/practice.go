package main

import (
	"encoding/json"
	"os"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/internal/gt"
)

// practiceCase is one entry of the practice mode's catalogue
// (internal/practice/catalog.json, author tree only).
type practiceCase struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	OWASP      []string `json:"owasp"`
	Difficulty string   `json:"difficulty"`
	Hints      gt.Hints `json:"hints"`
	// SinkFile is the file of the sink in the vulnerable tree, the answer
	// for cases that are found by reading the code.
	SinkFile string `json:"sinkFile"`
}

// writePracticeCatalog writes the released real cases with their hints.
func (r *result) writePracticeCatalog(dst string) error {
	hints := map[string]gt.Hints{}
	for _, cd := range r.cases {
		hints[cd.c.ID] = cd.c.Hints
	}
	out := []practiceCase{}
	for _, e := range r.gt.Cases {
		if e.Trap || e.Status != "v1" {
			continue
		}
		pc := practiceCase{ID: e.ID, Title: e.Title, OWASP: e.OWASP, Difficulty: e.Difficulty, Hints: hints[e.ID]}
		for _, l := range e.Variants[gt.Vulnerable].Locations {
			if l.Role == "sink" {
				pc.SinkFile = l.File
			}
		}
		out = append(out, pc)
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(dst, append(data, '\n'), 0o644) //nolint:gosec // G306: a source file of the author tree
}
