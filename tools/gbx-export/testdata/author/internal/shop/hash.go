package shop

import "crypto/md5"

// ETag is a cache key.
func ETag(b []byte) [16]byte {
	return md5.Sum(b) // gbx:VA-DEMO-02 sink
}

// Short has a // comment in a string: "// x".
func Short() string { return "// x" }
