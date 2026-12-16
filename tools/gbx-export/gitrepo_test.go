package main

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The generated repository is valid for git itself: fsck finds nothing, the
// work tree matches the index, and the earlier commit holds the removed file.
func TestGitRepo(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	work := map[string]*file{
		"README.md":         {data: []byte("hello\n")},
		"cmd/app/main.go":   {data: []byte("package main\n")},
		"cmd/app-tool/x.go": {data: []byte("package x\n")},
		"tools/run.sh":      {data: []byte("#!/bin/sh\n"), exec: true},
	}
	first := map[string]*file{"deploy/.env": {data: []byte("KEY=value\n")}}
	for k, v := range work {
		first[k] = v
	}
	g := newGitRepo()
	when := time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC)
	c1 := g.commit(g.tree(first), nil, "First", when)
	head := g.commit(g.tree(work), &c1, "Second", when.Add(time.Hour))

	dir := t.TempDir()
	all := g.files(head, work)
	for k, v := range work {
		all[k] = v
	}
	if err := writeDir(dir, all); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), gitBin, append([]string{"-C", dir}, args...)...) //nolint:gosec // G204: test helper
		cmd.Env = append(cmd.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("fsck", "--strict", "--no-dangling")
	if st := git("status", "--porcelain"); st != "" {
		t.Errorf("the work tree differs from the index:\n%s", st)
	}
	if got := git("show", "HEAD~1:deploy/.env"); got != "KEY=value" {
		t.Errorf("first commit .env = %q", got)
	}
	if got := git("log", "--format=%s|%an|%aI"); got != "Second|Breakpoint Events|2026-05-04T10:00:00Z\nFirst|Breakpoint Events|2026-05-04T09:00:00Z" {
		t.Errorf("log:\n%s", got)
	}
	if got := git("ls-files", "-s", "tools/run.sh"); !strings.HasPrefix(got, "100755 ") {
		t.Errorf("executable bit lost: %s", got)
	}
}
