package endpoint

import "testing"

// TestIsCanonicalLoopbackHTTPURLFreezesExactOrigins rejects parser-equivalent drift.
func TestIsCanonicalLoopbackHTTPURLFreezesExactOrigins(t *testing.T) {
	for _, value := range []string{
		"http://127.0.0.1:8080",
		"http://[::1]:8080",
	} {
		if !IsCanonicalLoopbackHTTPURL(value) {
			t.Fatalf("canonical loopback origin %q was rejected", value)
		}
	}
	for _, value := range []string{
		"http://127.0.0.1:8080?",
		"http://127.0.0.1:8080#",
		"http://127.0.0.1:8080/%23",
		"http://127.0.0.1:8080/",
		"http://127.0.0.1:08080",
		"http://127.0.0.1",
		"http://localhost:8080",
		"http://[::ffff:127.0.0.1]:8080",
		"https://127.0.0.1:8080",
	} {
		if IsCanonicalLoopbackHTTPURL(value) {
			t.Fatalf("noncanonical loopback origin %q was accepted", value)
		}
	}
}

// TestIsCanonicalLoopbackAuthorityFreezesExactAuthorities rejects mapped and named hosts.
func TestIsCanonicalLoopbackAuthorityFreezesExactAuthorities(t *testing.T) {
	for _, value := range []string{"127.0.0.1:9090", "[::1]:9090"} {
		if !IsCanonicalLoopbackAuthority(value) {
			t.Fatalf("canonical loopback authority %q was rejected", value)
		}
	}
	for _, value := range []string{
		"localhost:9090", "127.0.0.1:09090", "[::ffff:127.0.0.1]:9090",
	} {
		if IsCanonicalLoopbackAuthority(value) {
			t.Fatalf("noncanonical loopback authority %q was accepted", value)
		}
	}
}

// TestIsCanonicalMetricsAuthorityFreezesListenerScope rejects public and named scrape listeners.
func TestIsCanonicalMetricsAuthorityFreezesListenerScope(t *testing.T) {
	for _, value := range []string{"127.0.0.1:9090", "[::1]:9090", "10.0.0.5:9090", "[fd00::5]:9090", "0.0.0.0:9090", "[::]:9090"} {
		if !IsCanonicalMetricsAuthority(value) {
			t.Fatalf("metrics authority %q was rejected", value)
		}
	}
	for _, value := range []string{
		"", ":9090", "localhost:9090", "0.0.0.0:0", "0.0.0.0:09090", "192.0.2.1:9090",
		"[2001:db8::1]:9090", "169.254.1.1:9090", "[::ffff:10.0.0.5]:9090", "[fe80::1%lo0]:9090",
	} {
		if IsCanonicalMetricsAuthority(value) {
			t.Fatalf("metrics authority %q was accepted", value)
		}
	}
}

// TestMetricsHostAllowedSeparatesLoopbackFromNetwork proves mapped literals work and names do not.
func TestMetricsHostAllowedSeparatesLoopbackFromNetwork(t *testing.T) {
	const loopback, network = "127.0.0.1:9090", "0.0.0.0:9090"
	if !MetricsHostAllowed(loopback, loopback) || MetricsHostAllowed("192.0.2.1:9090", loopback) {
		t.Fatal("loopback listener widened its Host authority")
	}
	if !MetricsHostAllowed("192.0.2.1:19090", network) ||
		MetricsHostAllowed("metrics.example:9090", network) || MetricsHostAllowed("192.0.2.1", network) {
		t.Fatal("network listener Host admission changed")
	}
}
