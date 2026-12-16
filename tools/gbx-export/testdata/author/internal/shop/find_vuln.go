//go:build !secure

package shop

import "fmt"

// Find builds the lookup query.
func Find(name string) string {
	// gbx:VA-DEMO-01 source
	n := name
	return fmt.Sprintf("SELECT * FROM t WHERE n = '%s'", n) // gbx:VA-DEMO-01 sink
}
