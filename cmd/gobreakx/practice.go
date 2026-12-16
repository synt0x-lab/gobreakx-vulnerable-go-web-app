//go:build practice && !secure

package main

// The practice mode (internal/practice) is compiled into the vulnerable
// build with -tags practice. The exported trees have neither this file nor
// the package.
import _ "github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/practice"
