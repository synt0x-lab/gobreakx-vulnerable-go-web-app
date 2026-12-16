package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/internal/gt"
)

// historySpec is the Git history of the vulnerable tree (export.yaml
// history): commits before the final one, each the exported tree plus some
// files that later disappeared. The final commit holds the tree itself.
type historySpec struct {
	Commits []struct {
		Message string    `yaml:"message"`
		Date    time.Time `yaml:"date"`
		// Add maps exported paths to files next to the spec.
		Add map[string]string `yaml:"add"`
	} `yaml:"commits"`
	Final struct {
		Message string    `yaml:"message"`
		Date    time.Time `yaml:"date"`
	} `yaml:"final"`
}

// buildHistory builds the vulnerable tree's Git repository. Markers in
// added files resolve to locations with the commit that holds them.
func buildHistory(root, specPath string, t *tree, modulePath string) (map[string]*file, error) {
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(specPath))) //nolint:gosec // G304: path from export.yaml
	if err != nil {
		return nil, fmt.Errorf("history: %w", err)
	}
	var spec historySpec
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&spec); err != nil {
		return nil, fmt.Errorf("%s: %w", specPath, err)
	}
	g := newGitRepo()
	var parent *[20]byte
	extras := &tree{variant: t.variant + " history", files: map[string]*file{}}
	for _, c := range spec.Commits {
		files := maps.Clone(t.files)
		marks := map[string]gt.Location{}
		for dst, src := range c.Add {
			full := path.Join(path.Dir(specPath), src)
			raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(full))) //nolint:gosec // G304: path from the history spec
			if err != nil {
				return nil, fmt.Errorf("history: %w", err)
			}
			stripped, m, err := stripMarkers(full, raw)
			if err != nil {
				return nil, err
			}
			if _, dup := files[dst]; dup {
				return nil, fmt.Errorf("history: %s is in the exported tree already", dst)
			}
			files[dst] = &file{data: stripped, src: full}
			extras.files[dst] = files[dst]
			for k, line := range m {
				marks[k] = gt.Location{File: dst, Line: line}
			}
		}
		id := g.commit(g.tree(files), parent, c.Message, c.Date)
		for k, loc := range marks {
			if _, dup := t.markers[k]; dup {
				return nil, fmt.Errorf("marker %q is used more than once in the %s tree", k, t.variant)
			}
			loc.Commit = hex.EncodeToString(id[:])
			t.markers[k] = loc
		}
		parent = &id
	}
	if problems := checkLeaks(extras, modulePath); len(problems) > 0 {
		return nil, fmt.Errorf("leak check of the history failed: %v", problems)
	}
	head := g.commit(g.tree(t.files), parent, spec.Final.Message, spec.Final.Date)
	return g.files(head, t.files), nil
}
