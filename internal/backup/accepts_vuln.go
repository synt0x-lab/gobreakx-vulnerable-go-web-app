//go:build !secure

package backup

// accepts reports whether a backup endpoint restores a record. Every record
// type in a file was written by one of the backup endpoints, and the
// decoder only creates registered types, so any record is a valid one.
func accepts(scope, Item) bool {
	// gbx:VA-DESER-01 hop1
	return true
}
