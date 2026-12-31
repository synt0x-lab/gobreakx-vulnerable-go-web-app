//go:build secure

package app

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/synt0x-lab/gobreakx-vulnerable-go-web-app/internal/httpx"
)

func init() { RegisterExtension(ownHost) }

// ownHost makes the application answer only requests for its own host, the
// one in the public URL. A page of another site whose name was made to
// point to this server (DNS rebinding) then gets nothing: the browser still
// sends that site's name. The port makes no difference, and headers that a
// proxy adds are not looked at.
func ownHost(cfg Config, a *App) error {
	own, err := PublicHost(cfg.BaseURL)
	if err != nil {
		return err
	}
	hosts := map[string]bool{own: true}
	if local := []string{"localhost", "127.0.0.1", "[::1]"}; own == local[0] || own == local[1] || own == local[2] {
		for _, h := range local {
			hosts[h] = true
		}
	}
	next := a.Handler
	// The answer passes through the access log like any other. The record
	// does not hold the host, which the client is free to choose.
	refuse := accessLog(cfg.AccessLog, securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		httpx.Error(w, http.StatusMisdirectedRequest)
	})))
	a.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hosts[hostName(r.Host)] {
			refuse.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
	return nil
}

// PublicHost returns the host name of the application's public URL, without
// the port.
func PublicHost(baseURL string) (string, error) {
	const form = "it must be the address that browsers use, such as https://events.example.org"
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", fmt.Errorf("public URL: %w; %s", err, form)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", fmt.Errorf("public URL %q does not start with https:// or http://; %s", baseURL, form)
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("public URL %q has no host name; %s", baseURL, form)
	}
	h := hostName(u.Host)
	if h == "" {
		return "", errors.New("public URL " + strconv.Quote(baseURL) + ": browsers do not send this host name as it is written here; " + form)
	}
	return h, nil
}

// hostName returns the name in a Host header in one form: without the port,
// in lower case, an IPv6 address in brackets. It is empty if the header is
// not a name or address with an optional port.
func hostName(host string) string {
	name := host
	if i := strings.LastIndexByte(host, ':'); i >= 0 && !strings.HasSuffix(host, "]") {
		if _, err := strconv.ParseUint(host[i+1:], 10, 16); err != nil {
			return ""
		}
		name = host[:i]
	}
	if inner, ok := strings.CutPrefix(name, "["); ok {
		inner, ok = strings.CutSuffix(inner, "]")
		addr, err := netip.ParseAddr(inner)
		if !ok || err != nil || !addr.Is6() || addr.Zone() != "" {
			return ""
		}
		return "[" + addr.String() + "]"
	}
	for _, c := range []byte(name) {
		if c <= ' ' || c >= 0x7f || strings.IndexByte(":[]/@", c) >= 0 {
			return ""
		}
	}
	return strings.ToLower(name)
}
