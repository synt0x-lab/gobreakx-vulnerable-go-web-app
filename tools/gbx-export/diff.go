package main

import (
	"bytes"
	"fmt"
	"strings"
)

const diffContext = 3

// unifiedDiff returns a unified diff of a and b with diffContext lines of
// context, or nothing if they are equal. A missing file is given as nil.
// The files are small, so a quadratic LCS is good enough.
func unifiedDiff(nameA, nameB string, a, b []byte) []byte {
	if bytes.Equal(a, b) {
		return nil
	}
	x, y := splitLines(a), splitLines(b)
	ops := diffOps(x, y)

	var out bytes.Buffer
	if a == nil {
		nameA = "/dev/null"
	}
	if b == nil {
		nameB = "/dev/null"
	}
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", nameA, nameB)
	for i := 0; i < len(ops); {
		// Find the next change.
		for i < len(ops) && ops[i].kind == ' ' {
			i++
		}
		if i == len(ops) {
			break
		}
		start := max(0, i-diffContext)
		end := i
		// Extend the hunk while changes are within 2*context of each other.
		for j := i; j < len(ops); j++ {
			if ops[j].kind != ' ' {
				end = j + 1
			} else if j-end >= 2*diffContext {
				break
			}
		}
		end = min(len(ops), end+diffContext)
		h := ops[start:end]
		la, lb := hunkStart(h, 'a'), hunkStart(h, 'b')
		ca, cb := 0, 0
		for _, o := range h {
			if o.kind != '+' {
				ca++
			}
			if o.kind != '-' {
				cb++
			}
		}
		fmt.Fprintf(&out, "@@ -%s +%s @@\n", rangeStr(la, ca), rangeStr(lb, cb))
		for _, o := range h {
			out.WriteByte(o.kind)
			out.WriteString(o.text)
			if !strings.HasSuffix(o.text, "\n") {
				out.WriteString("\n\\ No newline at end of file\n")
			}
		}
		i = end
	}
	return out.Bytes()
}

type diffOp struct {
	kind   byte // ' ', '-', '+'
	text   string
	la, lb int // 1-based line in a / b (0 if absent)
}

func diffOps(x, y []string) []diffOp {
	n, m := len(x), len(y)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var ops []diffOp
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && x[i] == y[j]:
			ops = append(ops, diffOp{' ', x[i], i + 1, j + 1})
			i++
			j++
		case j < m && (i == n || lcs[i][j+1] > lcs[i+1][j]):
			ops = append(ops, diffOp{'+', y[j], 0, j + 1})
			j++
		default:
			ops = append(ops, diffOp{'-', x[i], i + 1, 0})
			i++
		}
	}
	return ops
}

// hunkStart returns the first line of side 'a' or 'b' in the hunk; for an
// empty side, the line before it (unified diff convention).
func hunkStart(h []diffOp, side byte) int {
	for _, o := range h {
		if side == 'a' && o.la > 0 {
			return o.la
		}
		if side == 'b' && o.lb > 0 {
			return o.lb
		}
	}
	return 0
}

func rangeStr(start, count int) string {
	if count == 1 {
		return fmt.Sprint(start)
	}
	if count == 0 && start > 0 {
		start--
	}
	return fmt.Sprintf("%d,%d", start, count)
}

func splitLines(b []byte) []string {
	lines := strings.SplitAfter(string(b), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}
