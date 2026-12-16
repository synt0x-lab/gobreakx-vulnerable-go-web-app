//go:build secure

package app

import "github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"

// debugRoutes adds nothing: the application does not serve runtime
// profiles or metrics on its public listener.
// gbx:VA-MISC-01 sink
func debugRoutes(*httpx.Routes) {}
