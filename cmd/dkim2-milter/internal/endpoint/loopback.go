// Package endpoint owns canonical local HTTP endpoint validation.
package endpoint

import (
	"net"
	"net/netip"
	"net/url"
	"strconv"
)

const httpScheme = "http"

// IsCanonicalLoopbackHTTPURL accepts one exact literal loopback HTTP origin.
func IsCanonicalLoopbackHTTPURL(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != httpScheme || parsed.Opaque != "" ||
		parsed.User != nil || parsed.Host == "" || parsed.Path != "" ||
		parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery ||
		parsed.Fragment != "" || parsed.RawFragment != "" ||
		parsed.Host != net.JoinHostPort(parsed.Hostname(), parsed.Port()) {
		return false
	}
	address, addressErr := netip.ParseAddr(parsed.Hostname())
	port, portErr := strconv.Atoi(parsed.Port())
	if addressErr != nil || portErr != nil || !address.IsLoopback() ||
		address.Zone() != "" || address.String() != parsed.Hostname() ||
		address.Is4In6() || port < 1 || port > 65_535 ||
		strconv.Itoa(port) != parsed.Port() {
		return false
	}
	canonical := httpScheme + "://" +
		net.JoinHostPort(address.String(), strconv.Itoa(port))
	return value == canonical && parsed.String() == canonical
}

// IsCanonicalLoopbackAuthority accepts one exact literal loopback host-port.
func IsCanonicalLoopbackAuthority(value string) bool {
	authority, ok := canonicalAuthority(value)
	return ok && authority.Addr().IsLoopback()
}

// IsCanonicalMetricsAuthority accepts one exact literal scrape listener on a
// loopback, private, or unspecified address. Public unicast addresses are
// rejected.
func IsCanonicalMetricsAuthority(value string) bool {
	authority, ok := canonicalAuthority(value)
	return ok && (authority.Addr().IsLoopback() || authority.Addr().IsPrivate() ||
		authority.Addr().IsUnspecified())
}

// MetricsHostAllowed requires the exact authority on a loopback listener. A
// network listener may sit behind an address or port mapping, so it accepts any
// literal IP authority; host names stay rejected and block DNS rebinding.
func MetricsHostAllowed(host, authority string) bool {
	if host == authority {
		return true
	}
	if IsCanonicalLoopbackAuthority(authority) {
		return false
	}
	_, ok := canonicalAuthority(host)
	return ok
}

// canonicalAuthority parses one exact unmapped zone-free literal host-port.
func canonicalAuthority(value string) (netip.AddrPort, bool) {
	authority, err := netip.ParseAddrPort(value)
	if err != nil || authority.Port() == 0 || authority.String() != value ||
		authority.Addr().Zone() != "" || authority.Addr().Is4In6() {
		return netip.AddrPort{}, false
	}
	return authority, true
}
