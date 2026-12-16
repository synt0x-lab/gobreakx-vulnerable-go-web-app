//go:build !secure

package app

import (
	_ "expvar" // registers /debug/vars on http.DefaultServeMux
	"net/http"
	// gbx:VA-MISC-01 hop1
	_ "net/http/pprof" // registers /debug/pprof/ on http.DefaultServeMux

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
)

// debugRoutes serves runtime metrics and profiles for performance work.
func debugRoutes(r *httpx.Routes) {
	// gbx:VA-MISC-01 sink
	r.Handle("/debug/", httpx.Public, http.DefaultServeMux.ServeHTTP)
}
