package httpjson

import (
	"context"
	"crypto/tls"
	"encoding"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/croessner/dkim2/cmd/dkim2d/internal/app"
	"github.com/croessner/dkim2/cmd/dkim2d/internal/config"
)

const (
	serverRuntimeRedacted = "dkim2d_http_server_runtime"
	serverNetworkTCP      = "tcp"
	serverHTTP11Protocol  = "http/1.1"
)

type serverListenFunc func(network, address string) (net.Listener, error)

// ServerFactory performs pure HTTP transport assembly.
type ServerFactory struct {
	listen serverListenFunc
}

// NewServerFactory constructs the production HTTP transport factory without
// acquiring any runtime resource.
func NewServerFactory() *ServerFactory {
	return &ServerFactory{listen: net.Listen}
}

// Assemble validates one immutable app snapshot and constructs its pure HTTP
// transport graph without opening a listener.
func (f *ServerFactory) Assemble(input app.HTTPAssemblyInput) (app.HTTPAssembly, error) {
	if f == nil || f.listen == nil || !input.Valid() {
		return nil, &serverRuntimeError{}
	}
	server := input.Snapshot().Server()
	dependencies := make([]any, 0, 5)
	if input.Observability() != nil {
		dependencies = append(dependencies, input.Observability())
	}
	// The signing application service is a boundary dependency only for the
	// routes that invoke it directly. A propagation-only daemon reaches it
	// through the propagation service, and a verification daemon that only
	// resolves received-DSN locality holds no signing service at all.
	if input.Snapshot().Signing().Enabled() && server.SigningRouteEnabled() &&
		!nilInterfaceValue(input.OperationService()) {
		dependencies = append(dependencies, input.OperationService())
		if server.SignEnabled() {
			dependencies = append(
				dependencies,
				signMatcherDependency{capabilityMatcher: input.SignCapability()},
			)
		}
		if server.ReviseEnabled() {
			dependencies = append(
				dependencies,
				reviseMatcherDependency{capabilityMatcher: input.ReviseCapability()},
			)
		}
		if server.DSNSignEnabled() {
			dependencies = append(
				dependencies,
				dsnSignMatcherDependency{capabilityMatcher: input.DSNSignCapability()},
			)
		}
		if server.SwitchPostDSNSignEnabled() {
			dependencies = append(
				dependencies,
				switchPostDSNSignMatcherDependency{capabilityMatcher: input.SwitchPostDSNSignCapability()},
			)
		}
		if server.BatchReviseEnabled() {
			dependencies = append(dependencies, batchReviseMatcherDependency{capabilityMatcher: input.BatchReviseCapability()})
		}
	}
	if server.DSNPropagateEnabled() && !nilInterfaceValue(input.PropagationService()) {
		dependencies = append(
			dependencies,
			input.PropagationService(),
			propagateMatcherDependency{capabilityMatcher: input.DSNPropagateCapability()},
		)
	}
	return newServerAssembly(
		input.BaseContext(),
		serverSettings{
			messageBytes:      server.MessageBytes(),
			authority:         server.Listen(),
			privateNetwork:    server.PrivateNetwork(),
			serverName:        server.TLSServerName(),
			tlsConfig:         input.ServerTLSConfig(),
			readHeaderTimeout: server.ReadHeaderTimeout(),
			readTimeout:       server.ReadTimeout(),
			writeTimeout:      server.WriteTimeout(),
			requestDeadline:   server.RequestDeadline(),
			shutdownTimeout:   server.ShutdownTimeout(),
			maxInFlight:       int(server.MaxInFlight()),
			maxWaiters:        int(server.MaxWaiters()),
			admissionWait:     server.AdmissionWait(),
			workingSetBytes:   server.WorkingSetBytes(),
			batchAggregate:    server.BatchAggregateBytes(),
			batchMaxInFlight:  batchPermits(server.BatchAggregateBytes(), server.BatchMaxInFlight()),
		},
		input.ProcessCapability(),
		input.Readiness(),
		input.Processor(),
		input.FatalNotifier(),
		input.ActivationAuthority(),
		input.ServeReturnObserver(),
		f.listen,
		dependencies...,
	)
}

type serverSettings struct {
	messageBytes      int
	authority         string
	privateNetwork    bool
	serverName        string
	tlsConfig         *tls.Config
	readHeaderTimeout time.Duration
	readTimeout       time.Duration
	writeTimeout      time.Duration
	requestDeadline   time.Duration
	shutdownTimeout   time.Duration
	maxInFlight       int
	maxWaiters        int
	admissionWait     time.Duration
	workingSetBytes   uint64
	batchAggregate    int
	batchMaxInFlight  int
}

// batchPermits returns the dedicated batch permit count only when a batch
// aggregate enables the dedicated pool.
func batchPermits(aggregate int, permits uint8) int {
	if aggregate == 0 {
		return 0
	}
	return int(permits)
}

// boundaryConfig projects the copied server snapshot onto the HTTP boundary.
func (s serverSettings) boundaryConfig() BoundaryConfig {
	return BoundaryConfig{
		MessageBytes:        s.messageBytes,
		Authority:           s.requestAuthority(),
		RequestDeadline:     s.requestDeadline,
		MaxInFlight:         s.maxInFlight,
		MaxWaiters:          s.maxWaiters,
		AdmissionWait:       s.admissionWait,
		WorkingSetBytes:     s.workingSetBytes,
		BatchAggregateBytes: s.batchAggregate,
		BatchMaxInFlight:    s.batchMaxInFlight,
	}
}

// valid reports whether the copied server snapshot retains every exact
// cross-field and resource bound enforced by configuration.
func (s serverSettings) valid() bool {
	return validServerAuthority(s.authority, s.privateNetwork) &&
		validRequestAuthority(s.authority, s.serverName, s.privateNetwork) &&
		validServerTLSConfig(s.tlsConfig, s.privateNetwork) &&
		s.readHeaderTimeout >= time.Second &&
		s.readHeaderTimeout <= 30*time.Second &&
		s.readTimeout >= time.Second &&
		s.readTimeout <= 120*time.Second &&
		s.requestDeadline >= time.Second &&
		s.requestDeadline <= 120*time.Second &&
		s.writeTimeout >= time.Second &&
		s.writeTimeout <= 180*time.Second &&
		s.shutdownTimeout >= time.Second &&
		s.shutdownTimeout <= 120*time.Second &&
		s.admissionWait >= 0 &&
		s.admissionWait <= maxProcessAdmissionWait &&
		s.admissionWait <= s.requestDeadline &&
		s.maxInFlight >= 1 &&
		s.maxInFlight <= maxProcessInFlight &&
		s.admittedConcurrency() &&
		s.maxWaiters >= 0 &&
		s.maxWaiters <= maxProcessWaiters &&
		s.readHeaderTimeout <= s.readTimeout &&
		s.readTimeout <= s.requestDeadline &&
		s.writeTimeout >= s.requestDeadline+time.Second
}

// defaultBoundaryMessageBytes is the raw-message ceiling applied when a caller
// leaves it unset. It matches the daemon's own server.message_bytes default.
const defaultBoundaryMessageBytes = 32 << 20

// admittedConcurrency reports whether the process working-set budget can own
// the configured concurrency at the configured message ceiling. Concurrency is
// never an independent number: it is what the budget covers. An unset ceiling
// resolves to the same default the HTTP boundary applies.
func (s serverSettings) admittedConcurrency() bool {
	config := s.boundaryConfig()
	if config.MessageBytes == 0 {
		config.MessageBytes = defaultBoundaryMessageBytes
	}
	resources, err := newBoundaryResources(config)
	if err != nil {
		return false
	}
	resources.admission.Close()
	if resources.batchAdmission != nil {
		resources.batchAdmission.Close()
	}
	return true
}

// requestAuthority returns the sole HTTP Host authority allowed by the selected transport.
func (s serverSettings) requestAuthority() string {
	if !s.privateNetwork {
		return s.authority
	}
	_, port, err := net.SplitHostPort(s.authority)
	if err != nil {
		return ""
	}
	return net.JoinHostPort(s.serverName, port)
}

// validRequestAuthority binds private TLS requests to the certificate DNS identity and listener port.
func validRequestAuthority(authority, serverName string, privateNetwork bool) bool {
	if !privateNetwork {
		return serverName == ""
	}
	_, port, err := net.SplitHostPort(authority)
	return err == nil && config.ValidTLSServerName(serverName) &&
		net.JoinHostPort(serverName, port) == serverName+":"+port
}

// validServerTLSConfig repeats the immutable TLS 1.3 transport invariants at assembly time.
func validServerTLSConfig(value *tls.Config, privateNetwork bool) bool {
	if !privateNetwork {
		return value == nil
	}
	return value != nil && value.MinVersion == tls.VersionTLS13 &&
		value.MaxVersion == tls.VersionTLS13 && len(value.Certificates) == 1 &&
		len(value.Certificates[0].Certificate) > 0 && len(value.NextProtos) == 1 &&
		value.NextProtos[0] == serverHTTP11Protocol
}

type serverAssembly struct {
	settings    serverSettings
	boundary    *HTTPBoundary
	gate        *HandlerRegistrationGate
	serveReturn app.ServeReturnObserver
	baseContext context.Context
	listen      serverListenFunc
	bindStarted atomic.Bool
}

// newServerAssembly constructs the full handler graph without acquiring a
// listener or performing external I/O.
func newServerAssembly(
	baseContext context.Context,
	settings serverSettings,
	matcher capabilityMatcher,
	readiness readinessSource,
	processor inboundProcessService,
	fatal FatalNotifier,
	activation activationAuthority,
	serveReturn app.ServeReturnObserver,
	listen serverListenFunc,
	dependencies ...any,
) (assembly *serverAssembly, resultErr error) {
	defer func() {
		if recover() != nil {
			assembly = nil
			resultErr = &serverRuntimeError{}
		}
	}()
	if !settings.valid() || nilInterfaceValue(matcher) ||
		nilInterfaceValue(readiness) || nilInterfaceValue(processor) ||
		nilInterfaceValue(fatal) || nilInterfaceValue(activation) ||
		nilInterfaceValue(serveReturn) ||
		nilInterfaceValue(baseContext) ||
		listen == nil {
		return nil, &serverRuntimeError{}
	}
	validator, err := NewRequestValidator()
	if err != nil {
		return nil, &serverRuntimeError{}
	}
	boundary, err := NewHTTPBoundary(
		settings.boundaryConfig(),
		matcher,
		readiness,
		processor,
		fatal,
		validator,
		dependencies...,
	)
	if err != nil {
		return nil, &serverRuntimeError{}
	}
	gate, err := newHandlerRegistrationGate(boundary, activation, fatal)
	if err != nil {
		return nil, &serverRuntimeError{}
	}
	return &serverAssembly{
		settings:    settings,
		boundary:    boundary,
		gate:        gate,
		serveReturn: serveReturn,
		baseContext: baseContext,
		listen:      listen,
	}, nil
}

// Bind performs the assembly's only listener acquisition and transfers exact
// ownership into one runtime.
func (a *serverAssembly) Bind(ctx context.Context) (runtime app.HTTPRuntime, resultErr error) {
	defer func() {
		if recover() != nil {
			runtime = nil
			resultErr = &serverRuntimeError{}
		}
	}()
	if a == nil || !a.settings.valid() || a.boundary == nil || a.gate == nil ||
		nilInterfaceValue(a.baseContext) || a.listen == nil ||
		nilInterfaceValue(ctx) || ctx.Err() != nil ||
		!a.bindStarted.CompareAndSwap(false, true) {
		return nil, &serverRuntimeError{}
	}
	network := serverNetworkTCP
	if a.settings.privateNetwork {
		host, _, _ := net.SplitHostPort(a.settings.authority)
		address, _ := netip.ParseAddr(host)
		if address.Is4() {
			network = "tcp4"
		} else {
			network = "tcp6"
		}
	}
	raw, err := a.listen(network, a.settings.authority)
	if err != nil || nilInterfaceValue(raw) {
		closeRawServerListener(raw)
		return nil, &serverRuntimeError{}
	}
	owned := false
	defer func() {
		if !owned {
			closeRawServerListener(raw)
		}
	}()
	if ctx.Err() != nil || !serverListenerMatches(raw, a.settings.authority) {
		return nil, &serverRuntimeError{}
	}
	if a.settings.tlsConfig != nil {
		raw = tls.NewListener(raw, a.settings.tlsConfig.Clone())
	}
	listener, err := NewServerListener(raw, currentHTTPDate)
	if err != nil || listener == nil {
		return nil, &serverRuntimeError{}
	}
	bound, err := newServerRuntime(
		a.baseContext,
		a.settings,
		a.boundary,
		a.gate,
		listener,
		a.serveReturn,
	)
	if err != nil {
		return nil, &serverRuntimeError{}
	}
	if ctx.Err() != nil {
		return nil, &serverRuntimeError{}
	}
	owned = true
	return bound, nil
}

// validServerAuthority accepts one canonical authority for the selected listener mode.
func validServerAuthority(authority string, privateNetwork bool) bool {
	host, portText, err := net.SplitHostPort(authority)
	if err != nil || host == "" || portText == "" {
		return false
	}
	address, err := netip.ParseAddr(host)
	if err != nil || address.Is4In6() ||
		address.Zone() != "" ||
		address.String() != host ||
		(privateNetwork && !address.IsPrivate()) ||
		(!privateNetwork && !address.IsLoopback()) {
		return false
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	return err == nil && port != 0 &&
		strconv.FormatUint(port, 10) == portText &&
		net.JoinHostPort(host, portText) == authority
}

// serverListenerMatches verifies that acquisition returned the exact requested
// canonical TCP authority.
func serverListenerMatches(listener net.Listener, authority string) (valid bool) {
	defer func() {
		if recover() != nil {
			valid = false
		}
	}()
	if nilInterfaceValue(listener) {
		return false
	}
	address := listener.Addr()
	return !nilInterfaceValue(address) &&
		address.Network() == serverNetworkTCP &&
		address.String() == authority
}

// closeRawServerListener contains arbitrary close behavior while relinquishing
// one failed acquisition.
func closeRawServerListener(listener net.Listener) {
	if nilInterfaceValue(listener) {
		return
	}
	defer func() {
		_ = recover()
	}()
	_ = listener.Close()
}

// currentHTTPDate returns one canonical IMF-fixdate without retaining clock
// state or subsecond precision.
func currentHTTPDate() (string, bool) {
	return time.Now().UTC().Truncate(time.Second).Format(http.TimeFormat), true
}

// String returns a constant content-free factory representation.
func (*ServerFactory) String() string { return serverRuntimeRedacted }

// GoString returns a constant content-free factory representation.
func (*ServerFactory) GoString() string { return serverRuntimeRedacted }

// Format prevents formatting verbs from traversing factory dependencies.
func (*ServerFactory) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, serverRuntimeRedacted)
}

// MarshalJSON rejects serialization of factory dependencies.
func (*ServerFactory) MarshalJSON() ([]byte, error) {
	return nil, &serverRuntimeError{}
}

// MarshalText rejects text serialization of factory dependencies.
func (*ServerFactory) MarshalText() ([]byte, error) {
	return nil, &serverRuntimeError{}
}

// String returns a constant content-free assembly representation.
func (*serverAssembly) String() string { return serverRuntimeRedacted }

// GoString returns a constant content-free assembly representation.
func (*serverAssembly) GoString() string { return serverRuntimeRedacted }

// Format prevents formatting verbs from traversing assembly dependencies.
func (*serverAssembly) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, serverRuntimeRedacted)
}

// MarshalJSON rejects serialization of assembly dependencies.
func (*serverAssembly) MarshalJSON() ([]byte, error) {
	return nil, &serverRuntimeError{}
}

// MarshalText rejects text serialization of assembly dependencies.
func (*serverAssembly) MarshalText() ([]byte, error) {
	return nil, &serverRuntimeError{}
}

var (
	_ app.HTTPFactory        = (*ServerFactory)(nil)
	_ app.HTTPAssembly       = (*serverAssembly)(nil)
	_ fmt.Formatter          = (*ServerFactory)(nil)
	_ fmt.Formatter          = (*serverAssembly)(nil)
	_ json.Marshaler         = (*ServerFactory)(nil)
	_ json.Marshaler         = (*serverAssembly)(nil)
	_ encoding.TextMarshaler = (*ServerFactory)(nil)
	_ encoding.TextMarshaler = (*serverAssembly)(nil)
)
