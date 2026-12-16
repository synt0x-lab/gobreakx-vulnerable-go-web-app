//go:build secure

package backup

// accepts reports whether a backup endpoint restores a record. gob creates
// any registered type for an interface value, and the registry is shared
// by the whole process, so the file, not the endpoint, chooses the types:
// each endpoint lists the record types it restores.
func accepts(s scope, it Item) bool {
	// gbx:VA-DESER-01 hop1
	switch it.(type) {
	case EventRecord, CouponRecord:
		return s == scopeOrg
	case UserRecord:
		return s == scopeAccounts
	}
	return false
}
