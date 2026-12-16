package main

import (
	"fmt"
	"sort"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/tools/internal/gt"
)

// Release conditions of the v1 catalogue (plan, catalogue chapter 3).
const (
	minRealPerCategory  = 2
	minTrapsPerCategory = 1
	minHard             = 6
	minPerToolClass     = 2
)

var (
	owaspCategories = []string{
		"A01:2025", "A02:2025", "A03:2025", "A04:2025", "A05:2025",
		"A06:2025", "A07:2025", "A08:2025", "A09:2025", "A10:2025",
	}
	toolClasses = []string{"sast", "dast", "sca", "secret", "iac", "ci"}
)

// checkCoverage returns the v1 conditions that the released cases do not
// meet.
func checkCoverage(cases []gt.Entry) []string {
	realCases, traps := map[string]int{}, map[string]int{}
	tools := map[string]int{}
	hard, medium, total := 0, 0, 0
	for _, e := range cases {
		if e.Status != "v1" {
			continue
		}
		for _, o := range e.OWASP {
			if e.Trap {
				traps[o]++
			} else {
				realCases[o]++
			}
		}
		if e.Trap {
			continue
		}
		total++
		switch e.Difficulty {
		case "hard":
			hard++
		case "medium":
			medium++
		}
		for _, d := range e.DetectableBy {
			tools[d]++
		}
	}
	var problems []string
	for _, o := range owaspCategories {
		if realCases[o] < minRealPerCategory {
			problems = append(problems, fmt.Sprintf("%s: %d real cases, need %d", o, realCases[o], minRealPerCategory))
		}
		if traps[o] < minTrapsPerCategory {
			problems = append(problems, fmt.Sprintf("%s: %d traps, need %d", o, traps[o], minTrapsPerCategory))
		}
	}
	if hard < minHard {
		problems = append(problems, fmt.Sprintf("%d hard real cases, need %d", hard, minHard))
	}
	if 3*medium < total {
		problems = append(problems, fmt.Sprintf("%d of %d real cases are medium, need a third", medium, total))
	}
	for _, c := range toolClasses {
		if tools[c] < minPerToolClass {
			problems = append(problems, fmt.Sprintf("tool class %s: %d real cases, need %d", c, tools[c], minPerToolClass))
		}
	}
	sort.Strings(problems)
	return problems
}
