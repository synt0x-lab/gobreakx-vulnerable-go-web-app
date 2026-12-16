// Package netguard builds HTTP clients for outbound requests to addresses
// that users choose (event imports, webhooks).
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"syscall"
	"time"
)

// ErrForbidden is returned when the destination address is not public.
var ErrForbidden = errors.New("destination address is not allowed")

// Client returns an HTTP client that connects only to public unicast
// addresses. The check runs on the resolved address of every connection,
// so it also covers redirects and DNS answers that change between lookups.
// Hosts in allow (host names as written in the URL) are exempt; the
// development environment uses this for its internal services.
func Client(timeout time.Duration, allow []string) *http.Client {
	guarded := &net.Dialer{Timeout: 5 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || !Public(ip) {
			return fmt.Errorf("%w: %s", ErrForbidden, host)
		}
		return nil
	}}
	plain := &net.Dialer{Timeout: 5 * time.Second}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err == nil && slices.Contains(allow, host) {
			return plain.DialContext(ctx, network, addr)
		}
		return guarded.DialContext(ctx, network, addr)
	}
	return &http.Client{Timeout: timeout, Transport: tr}
}

// Public reports whether ip is a public unicast address.
func Public(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() &&
		!cgnat.Contains(ip) && !ip.IsMulticast() && !ip.IsUnspecified()
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")
