package webhooks

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const maxURLLength = 2048

var (
	ErrBlockedAddress = errors.New("destination address is not allowed")
	ErrInvalidURL     = errors.New("invalid webhook URL")
)

// Never reachable, whatever the instance option says: link-local holds cloud metadata
// endpoints, and the rest is not a unicast destination a receiver can live on.
var alwaysBlockedPrefixes = mustPrefixes(
	"0.0.0.0/8",
	"169.254.0.0/16",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	// RFC 8215 local-use NAT64: where the IPv4 address sits depends on the operator's
	// prefix length, so it cannot be unwrapped and judged like 64:ff9b::/96.
	"64:ff9b:1::/48",
	"100::/64",
	"2001:db8::/32",
	"fe80::/10",
	"ff00::/8",
)

// Allowed only with WEBHOOKS_ALLOW_PRIVATE_NETWORKS, for receivers inside the operator's network.
var privatePrefixes = mustPrefixes(
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"::1/128",
	"fc00::/7",
	"fec0::/10",
)

var (
	nat64Prefix  = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour    = netip.MustParsePrefix("2002::/16")
	ipv4Compat   = netip.MustParsePrefix("::/96")
	ipv4Loopback = netip.MustParseAddr("127.0.0.1")
)

func mustPrefixes(cidrs ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, cidr := range cidrs {
		prefixes = append(prefixes, netip.MustParsePrefix(cidr))
	}
	return prefixes
}

type addressPolicy struct {
	allowPrivate func() bool
}

func (p addressPolicy) privateAllowed() bool {
	return p.allowPrivate != nil && p.allowPrivate()
}

func (p addressPolicy) checkAddr(addr netip.Addr) error {
	addr = addr.WithZone("").Unmap()

	// An IPv6 address that only wraps an IPv4 one is judged by the IPv4 address it reaches.
	if addr.Is6() {
		if embedded, ok := embeddedIPv4(addr); ok {
			return p.checkAddr(embedded)
		}
	}

	for _, prefix := range alwaysBlockedPrefixes {
		if prefix.Contains(addr) {
			return fmt.Errorf("%w: %s is in %s", ErrBlockedAddress, addr, prefix)
		}
	}
	if p.privateAllowed() {
		return nil
	}
	for _, prefix := range privatePrefixes {
		if prefix.Contains(addr) {
			return fmt.Errorf("%w: %s is a private address (set WEBHOOKS_ALLOW_PRIVATE_NETWORKS=true to allow it)", ErrBlockedAddress, addr)
		}
	}
	return nil
}

func embeddedIPv4(addr netip.Addr) (netip.Addr, bool) {
	b := addr.As16()
	switch {
	case nat64Prefix.Contains(addr), ipv4Compat.Contains(addr) && addr != netip.IPv6Unspecified() && addr != netip.IPv6Loopback():
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	case sixToFour.Contains(addr):
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	}
	return netip.Addr{}, false
}

// control runs on the exact IP:port a socket is about to connect to, after name
// resolution, so a DNS answer that changes between a check and the connect (DNS
// rebinding) cannot reach a blocked address.
func (p addressPolicy) control(_ string, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrBlockedAddress, address)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrBlockedAddress, address)
	}
	return p.checkAddr(addr)
}

// validateURL rejects what can be judged without resolving the host. DNS is not
// consulted here: the answer can change later, so the dial-time check is the one
// that enforces the policy.
func (p addressPolicy) validateURL(raw string) error {
	if raw == "" || len(raw) > maxURLLength {
		return fmt.Errorf("%w: must be 1-%d characters", ErrInvalidURL, maxURLLength)
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidURL, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("%w: scheme must be http or https", ErrInvalidURL)
	}
	if parsed.Opaque != "" || parsed.Host == "" || parsed.Hostname() == "" {
		return fmt.Errorf("%w: host is required", ErrInvalidURL)
	}
	if parsed.User != nil {
		return fmt.Errorf("%w: credentials in the URL are not allowed", ErrInvalidURL)
	}
	// url.Parse checks only that the port is numeric; an empty one means the scheme's default.
	if port := parsed.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("%w: port must be 1-65535", ErrInvalidURL)
		}
	}

	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return p.checkAddr(ipv4Loopback)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return p.checkAddr(addr)
	}
	return nil
}

const (
	requestTimeout = 10 * time.Second
	dialTimeout    = 5 * time.Second
)

func (p addressPolicy) newClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
		Control:   p.control,
	}
	transport := &http.Transport{
		// An egress proxy would be the only address the dial check sees.
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: requestTimeout,
		MaxIdleConns:          20,
		IdleConnTimeout:       90 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
