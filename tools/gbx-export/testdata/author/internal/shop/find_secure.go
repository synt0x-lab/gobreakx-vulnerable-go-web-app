//go:build secure

package shop

// Find builds the lookup query.
func Find(name string) string {
	n := name // gbx:VA-DEMO-01 source
	_ = n
	return "SELECT * FROM t WHERE n = ?" // gbx:VA-DEMO-01 sink
}
