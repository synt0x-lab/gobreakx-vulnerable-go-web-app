package netguard

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

// refused are addresses that are not public. For every network of the
// filter they include the first and the last address.
var refused = []string{
	"127.0.0.1", "::1", "0.0.0.0", "::", "10.1.2.3", "172.16.0.1", "192.168.0.1", "fd00::1", "fd00:ec2::254",
	"169.254.169.254", "fe80::1", "224.0.0.1", "ff02::1",

	"0.0.0.1", "0.1.2.3", "0.255.255.255",
	"100.64.0.0", "100.64.0.1", "100.127.255.255",
	"168.63.129.16",
	"192.0.0.0", "192.0.0.8", "192.0.0.255",
	"192.0.2.0", "192.0.2.1", "192.0.2.255",
	"192.88.99.0", "192.88.99.255",
	"198.18.0.0", "198.18.0.1", "198.19.255.255",
	"198.51.100.0", "198.51.100.1", "198.51.100.255",
	"203.0.113.0", "203.0.113.1", "203.0.113.255",
	"240.0.0.0", "240.0.0.1", "255.255.255.254", "255.255.255.255",

	"2001::", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
	"2001:db8::", "2001:db8::1", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
	"2002::", "2002:7f00:1::1", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
	"3fff::", "3fff::1", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff",

	// Outside 2000::/3.
	"1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "4000::",
	"::7f00:1", "::ffff:0:7f00:1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::1",
	"100::1", "5f00::1", "fec0::1",

	// IPv4-mapped and with a zone.
	"::ffff:127.0.0.1", "::ffff:192.0.2.1", "::ffff:168.63.129.16",
	"fe80::1%eth0", "2001:db8::1%eth0", "::ffff:192.0.2.1%eth0",
}

// public are public addresses, among them the direct neighbors of the
// networks of the filter, where these are public.
var public = []string{
	"1.1.1.1", "8.8.8.8", "::ffff:8.8.8.8", "2001:4860:4860::8888", "2606:4700:4700::1111", "2606:4700:4700::1111%eth0",

	"1.0.0.0",
	"100.63.255.255", "100.128.0.0",
	"168.63.129.15", "168.63.129.17",
	"191.255.255.255", "192.0.1.0",
	"192.0.1.255", "192.0.3.0",
	"192.88.98.255", "192.88.100.0",
	"198.17.255.255", "198.20.0.0",
	"198.51.99.255", "198.51.101.0",
	"203.0.112.255", "203.0.114.0",

	"2000::", "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
	"2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2001:200::",
	"2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db9::",
	"2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2003::",
	"3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "3fff:1000::",
}

func TestPublic(t *testing.T) {
	for _, addr := range refused {
		if Public(netip.MustParseAddr(addr)) {
			t.Errorf("Public(%s) = true, want false", addr)
		}
	}
	for _, addr := range public {
		if !Public(netip.MustParseAddr(addr)) {
			t.Errorf("Public(%s) = false, want true", addr)
		}
	}
	if Public(netip.Addr{}) {
		t.Error("Public of the zero Addr = true, want false")
	}
}

// TestClientRefuses needs no network: the check runs before the connection
// is opened.
func TestClientRefuses(t *testing.T) {
	c := Client(time.Second, nil)
	for _, addr := range refused {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://placeholder/", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		req.URL.Host = net.JoinHostPort(addr, "80")
		resp, err := c.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrForbidden) {
			t.Errorf("GET %s: %v, want ErrForbidden", req.URL, err)
		}
	}
}
