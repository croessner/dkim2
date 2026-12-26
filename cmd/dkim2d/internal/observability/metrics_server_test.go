package observability

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/croessner/dkim2/cmd/dkim2d/internal/config"
)

// TestMetricsScrapeHandlerAdmission proves the listener serves only the scrape
// path and distinguishes loopback from network Host authorities.
func TestMetricsScrapeHandlerAdmission(t *testing.T) {
	metrics, err := NewMetrics()
	if err != nil {
		t.Fatal(err)
	}
	const loopback, network, mapped = "127.0.0.1:9169", "0.0.0.0:9169", "192.0.2.1:9169"
	for _, test := range []struct {
		name, listen, method, target, host, body string
		status                                   int
	}{
		{name: "loopback exact", listen: loopback, host: loopback, status: http.StatusOK},
		{name: "loopback other address", listen: loopback, host: mapped, status: http.StatusBadRequest},
		{name: "network mapped address", listen: network, host: mapped, status: http.StatusOK},
		{name: "network mapped port", listen: network, host: "[2001:db8::1]:19169", status: http.StatusOK},
		{name: "network host name", listen: network, host: "metrics.example:9169", status: http.StatusBadRequest},
		{name: "network missing port", listen: network, host: "192.0.2.1", status: http.StatusBadRequest},
		{name: "head", listen: network, method: http.MethodHead, host: mapped, status: http.StatusMethodNotAllowed},
		{name: "body", listen: network, host: mapped, body: "x", status: http.StatusBadRequest},
		{name: "query", listen: network, target: "/metrics?x=1", host: mapped, status: http.StatusNotFound},
		{name: "process route", listen: network, method: http.MethodPost, target: "/v1/process", host: mapped, status: http.StatusNotFound},
		{name: "health route", listen: network, target: "/healthz", host: mapped, status: http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			method, target := test.method, test.target
			if method == "" {
				method = http.MethodGet
			}
			if target == "" {
				target = metricsScrapePath
			}
			request := httptest.NewRequest(method, target, strings.NewReader(test.body))
			request.Host = test.host
			response := httptest.NewRecorder()
			metricsScrapeHandler(test.listen, netip.MustParseAddrPort(test.listen).Addr(), metrics).
				ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d", response.Code, test.status)
			}
			if exposed := bytes.Contains(response.Body.Bytes(), []byte("dkim2d_")); exposed != (test.status == http.StatusOK) {
				t.Fatalf("exposition present = %t", exposed)
			}
		})
	}
}

// TestRuntimeOwnsMetricsListener proves bind, scrape, release, and bind failure.
func TestRuntimeOwnsMetricsListener(t *testing.T) {
	reserved, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	authority := reserved.Addr().String()
	snapshot, err := config.Load([]byte(testObservabilityConfig), config.FlagValues{})
	if err != nil {
		t.Fatal("test config rejected")
	}
	if snapshot.Observability().MetricsListen() != "" {
		t.Fatal("metrics listener enabled by default")
	}
	t.Setenv("DKIM2D_OBSERVABILITY_METRICS_LISTEN", authority)
	snapshot, err = config.Load([]byte(testObservabilityConfig), config.FlagValues{})
	if err != nil {
		t.Fatal("metrics listener rejected")
	}
	start := func() (*Runtime, error) {
		return NewRuntime(context.Background(), snapshot.Observability(), io.Discard, config.TracingStartupMaterial{})
	}
	if _, err := start(); err == nil {
		t.Fatal("occupied metrics listener did not fail startup")
	}
	if err := reserved.Close(); err != nil {
		t.Fatal(err)
	}
	runtime, err := start()
	if err != nil {
		t.Fatal("metrics listener did not start")
	}
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Get("http://" + authority + metricsScrapePath)
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK ||
		response.Header.Get("Content-Type") != MetricsContentType ||
		!bytes.Contains(body, []byte("dkim2d_")) {
		t.Fatal("live scrape failed")
	}
	if err := runtime.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	released, err := net.Listen("tcp4", authority)
	if err != nil {
		t.Fatal("shutdown kept the metrics listener")
	}
	_ = released.Close()
}
