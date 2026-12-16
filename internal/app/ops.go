package app

import (
	"net/http"
	"net/http/pprof"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
)

// opsHandler serves runtime profiles for the operator. It is a mux of its
// own, not http.DefaultServeMux, and cmd/gobreakx serves it only on a
// separate listener that must be a loopback address (GBX_OPS_LISTEN);
// every request also needs a platform administrator's session or API token.
func opsHandler(guard httpx.Guard) http.Handler {
	mux := http.NewServeMux()
	// gbx:VA-MISC-05 sink
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	return guard(httpx.Admin, mux)
}
