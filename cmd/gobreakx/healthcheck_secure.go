//go:build secure

package main

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/app"
)

// healthcheck asks the local server for /healthz (the container image has
// no shell or curl). The server answers only requests for its public host.
func healthcheck(listen string) int {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return 1
	}
	host, err := app.PublicHost(envOr("GBX_BASE_URL", defaultBaseURL))
	if err != nil {
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+port+"/healthz", nil)
	if err != nil {
		return 1
	}
	req.Host = host
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
