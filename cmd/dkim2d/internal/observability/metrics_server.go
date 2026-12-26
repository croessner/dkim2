package observability

import (
	"context"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/croessner/dkim2/cmd/dkim2d/internal/config"
)

const (
	metricsScrapePath     = "/metrics"
	metricsScrapeMaxBytes = 256 << 10
)

// metricsServer owns the optional scrape-only listener. It never serves the
// daemon API, health, or readiness routes.
type metricsServer struct {
	server *http.Server
	done   chan struct{}
	stop   sync.Once
}

// startMetricsServer binds the configured scrape listener or returns nil when
// none is configured. A bind failure is a startup failure.
func startMetricsServer(
	ctx context.Context,
	authority string,
	metrics *Metrics,
	unexpectedExit func(),
) (*metricsServer, error) {
	if authority == "" {
		return nil, nil
	}
	if ctx == nil || metrics == nil || unexpectedExit == nil ||
		!config.ValidMetricsListener(authority) {
		return nil, errRejectedRecord
	}
	configured, err := netip.ParseAddrPort(authority)
	if err != nil {
		return nil, errRejectedRecord
	}
	// The explicit family keeps an unspecified IPv4 listener IPv4-only.
	network := "tcp6"
	if configured.Addr().Is4() {
		network = "tcp4"
	}
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(ctx, network, authority)
	if err != nil {
		return nil, errRejectedRecord
	}
	owner := &metricsServer{
		server: &http.Server{
			Handler:           metricsScrapeHandler(authority, configured.Addr(), metrics),
			ReadHeaderTimeout: time.Second,
			ReadTimeout:       2 * time.Second,
			WriteTimeout:      5 * time.Second,
			IdleTimeout:       time.Second,
			MaxHeaderBytes:    8 << 10,
			ErrorLog:          log.New(io.Discard, "", 0),
		},
		done: make(chan struct{}),
	}
	owner.server.SetKeepAlivesEnabled(false)
	go func() {
		defer close(owner.done)
		if serveErr := owner.server.Serve(listener); serveErr != http.ErrServerClosed {
			unexpectedExit()
		}
	}()
	return owner, nil
}

// close releases the listener and every scrape connection and joins the worker.
func (s *metricsServer) close() {
	if s == nil {
		return
	}
	s.stop.Do(func() {
		_ = s.server.Close()
		<-s.done
	})
}

// metricsScrapeHandler answers only an exact bodyless GET of the scrape path.
func metricsScrapeHandler(authority string, address netip.Addr, metrics *Metrics) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		if request.RequestURI != metricsScrapePath {
			http.Error(writer, "not found", http.StatusNotFound)
			return
		}
		if request.Method != http.MethodGet {
			writer.Header().Set("Allow", http.MethodGet)
			http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !metricsHostAllowed(request.Host, authority, address) ||
			request.ContentLength != 0 || len(request.TransferEncoding) != 0 {
			http.Error(writer, "request rejected", http.StatusBadRequest)
			return
		}
		body, err := metrics.Gather()
		if err != nil || len(body) > metricsScrapeMaxBytes {
			http.Error(writer, "metrics unavailable", http.StatusInternalServerError)
			return
		}
		writer.Header().Set("Content-Type", MetricsContentType)
		writer.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = writer.Write(body)
	})
}

// metricsHostAllowed requires the exact authority on a loopback listener. A
// network listener may sit behind an address or port mapping, so it accepts any
// literal IP authority; host names stay rejected and block DNS rebinding.
func metricsHostAllowed(host, authority string, address netip.Addr) bool {
	if address.IsLoopback() {
		return host == authority
	}
	parsed, err := netip.ParseAddrPort(host)
	return err == nil && parsed.Port() != 0 && parsed.Addr().Zone() == "" &&
		parsed.String() == host
}

// metricsExitReporter records an unexpected listener loss without its raw error.
func metricsExitReporter(logger *Logger) func() {
	return func() {
		logger.Slog().Error(
			"telemetry.export.failed",
			slog.String("operation", "telemetry_export"),
			slog.String("result", valueInternal),
			slog.String("error_class", valueTransport),
		)
	}
}
