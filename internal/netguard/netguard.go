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
	// Prefix.Contains is false for an IPv4-mapped address in an IPv4 prefix,
	// and for every address with a zone.
	ip = ip.Unmap().WithZone("")
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is6() && !globalIPv6.Contains(ip) {
		return false
	}
	return !slices.ContainsFunc(special, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// globalIPv6 is the only IPv6 block allocated for global unicast, so special
// networks assigned outside it later are refused too. Outside it are, among
// others, discard-only, segment routing and site-local addresses and forms
// that embed an IPv4 address. One of these is NAT64 (64:ff9b::/96), so on an
// IPv6-only network with DNS64 IPv4 hosts are out of reach.
var globalIPv6 = netip.MustParsePrefix("2000::/3")

// special are the networks that are not public although the methods of
// netip.Addr and globalIPv6 let them through.
var special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),        // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),    // shared (CGNAT)
	netip.MustParsePrefix("168.63.129.16/32"), // Azure platform
	netip.MustParsePrefix("192.0.0.0/24"),     // protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),     // documentation
	netip.MustParsePrefix("192.88.99.0/24"),   // 6to4 relays
	netip.MustParsePrefix("198.18.0.0/15"),    // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"),  // documentation
	netip.MustParsePrefix("203.0.113.0/24"),   // documentation
	netip.MustParsePrefix("240.0.0.0/4"),      // reserved
	netip.MustParsePrefix("2001::/23"),        // protocol assignments, Teredo
	netip.MustParsePrefix("2001:db8::/32"),    // documentation
	netip.MustParsePrefix("2002::/16"),        // 6to4
	netip.MustParsePrefix("3fff::/20"),        // documentation
}
