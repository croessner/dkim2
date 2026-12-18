package daemon

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/croessner/dkim2/authresults"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/croessner/dkim2/cmd/dkim2-milter/internal/daemon/generated"
	"github.com/croessner/dkim2/cmd/dkim2-milter/internal/daemon/wire"
	"github.com/croessner/dkim2/cmd/dkim2-milter/internal/milter"
	"github.com/croessner/dkim2/cmd/dkim2-milter/internal/resource"
)

const (
	fixedUserAgent      = "dkim2-milter/1"
	modeInbound         = "inbound"
	modeOriginator      = "originator"
	modeOrdinaryTransit = "ordinary_transit"
	modePostfixDSN      = "postfix_dsn"
	daemonScheme        = "http"
	routeProcess        = "/v1/process"
	routeSign           = "/v1/sign"
	routeRevise         = "/v1/revise"
	routeDeliveryStatus = "/v1/dsn/sign"
	redactedHandler     = "dkim2_milter_daemon_handler{redacted}"
	operationProcess    = "process"
	operationSign       = "sign"
	operationDSNSign    = "delivery_status"
	verificationPass    = "pass"
	verificationNone    = "none"
	cacheControlNoStore = "no-store"
	connectionClose     = "close"
)

// Handler calls exactly one generated daemon operation for each EOM snapshot.
type Handler struct {
	state *handlerState
}

// handlerState keeps copied holders opaque through one private guard.
type handlerState struct {
	guard *handlerGuard
}

// handlerGuard owns transport and sensitive request identity.
type handlerGuard struct {
	client       *generated.ClientWithResponses
	transport    *http.Transport
	capability   *Capability
	mu           *sync.RWMutex
	closed       bool
	mode         string
	tenant       string
	domain       string
	domainSource milter.DomainSource
	nullSender   milter.NullSenderPolicy
	dsnDomain    string
	authservID   string
}

// HandlerOption configures one optional mode-confined handler policy.
type HandlerOption func(*handlerOptions)

// handlerOptions collects optional policies before they are validated
// against the adapter mode.
type handlerOptions struct {
	nullSender milter.NullSenderPolicy
}

// WithNullSenderPolicy selects how an originator handler treats a null
// reverse path. Any value other than reject is refused outside originator mode.
func WithNullSenderPolicy(policy milter.NullSenderPolicy) HandlerOption {
	return func(options *handlerOptions) { options.nullSender = policy }
}

// validFor reports whether the collected options are admissible for mode.
func (o handlerOptions) validFor(mode string) bool {
	return o.nullSender.Known() &&
		(mode == modeOriginator || o.nullSender == milter.NullSenderReject)
}

// NewHandler constructs a generated-client boundary with a confined transport.
func NewHandler(
	endpoint string,
	capability *Capability,
	mode string,
	tenant string,
	domain string,
	domainSource milter.DomainSource,
	dsnDomain string,
	authservID string,
	opts ...HandlerOption,
) (*Handler, error) {
	options := handlerOptions{nullSender: milter.NullSenderReject}
	for _, apply := range opts {
		if apply == nil {
			return nil, &Error{}
		}
		apply(&options)
	}
	if !options.validFor(mode) || capability == nil ||
		(mode != modeInbound && mode != modeOriginator && mode != modeOrdinaryTransit &&
			mode != modePostfixDSN) ||
		!validSigningIdentity(mode, tenant, domain, domainSource, dsnDomain) ||
		(mode != modeInbound && authservID != "") {
		return nil, &Error{}
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != daemonScheme || parsed.Host == "" {
		return nil, &Error{}
	}
	route := capabilityRoute(mode)
	if err := capability.bindRequestTarget(endpoint, route); err != nil {
		return nil, &Error{}
	}
	transport := &http.Transport{
		Proxy:                  nil,
		DisableCompression:     true,
		DisableKeepAlives:      false,
		MaxIdleConns:           4,
		MaxIdleConnsPerHost:    4,
		MaxConnsPerHost:        8,
		IdleConnTimeout:        30 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		ResponseHeaderTimeout:  0,
		DialContext:            exactDialer(parsed.Host),
	}
	httpClient := &http.Client{
		Transport: responseLimitTransport{
			next: transport,
			max:  resource.DaemonResponseBytes,
		},
		CheckRedirect: rejectRedirect,
	}
	client, err := generated.NewClientWithResponses(
		endpoint,
		generated.WithHTTPClient(httpClient),
		generated.WithRequestEditorFn(editFixedRequest),
		generated.WithRequestEditorFn(capability.EditRequest),
	)
	if err != nil {
		transport.CloseIdleConnections()
		return nil, &Error{}
	}
	return &Handler{state: &handlerState{guard: &handlerGuard{
		client: client, transport: transport, capability: capability, mode: mode,
		mu: &sync.RWMutex{}, tenant: tenant, domain: domain,
		domainSource: domainSource, nullSender: options.nullSender,
		dsnDomain: dsnDomain, authservID: authservID,
	},
	}}, nil
}

// validSigningIdentity enforces route-owned domain-selection authority.
func validSigningIdentity(
	mode, tenant, domain string,
	domainSource milter.DomainSource,
	dsnDomain string,
) bool {
	switch mode {
	case modeInbound:
		return tenant == "" && domain == "" && dsnDomain == "" &&
			domainSource == milter.DomainSourceStatic
	case modeOriginator:
		return tenant != "" && milter.ValidSigningDomainAuthority(dsnDomain) &&
			(domainSource == milter.DomainSourceStatic &&
				milter.ValidSigningDomainAuthority(domain) ||
				domainSource == milter.DomainSourceEnvelopeSender && domain == "")
	case modeOrdinaryTransit:
		return tenant != "" && dsnDomain == "" &&
			milter.ValidSigningDomainAuthority(domain) &&
			domainSource == milter.DomainSourceStatic
	case modePostfixDSN:
		return tenant != "" && domain == "" && dsnDomain == "" &&
			domainSource == milter.DomainSourceVerifiedEmbedded
	default:
		return false
	}
}

// capabilityRoute maps one validated adapter mode to its sole credentialed route.
func capabilityRoute(mode string) string {
	switch mode {
	case modeInbound:
		return routeProcess
	case modeOriginator:
		return routeSign
	case modeOrdinaryTransit:
		return routeRevise
	case modePostfixDSN:
		return routeDeliveryStatus
	default:
		return ""
	}
}

// Handle maps immutable Milter input into one generated request and response.
func (h *Handler) Handle(
	ctx context.Context,
	message milter.Message,
) (result milter.Result, resultErr error) {
	state := h.privateState()
	if state == nil {
		return milter.Result{}, &milter.Error{Class: milter.FailureContract}
	}
	state.mu.RLock()
	defer state.mu.RUnlock()
	if state.closed || state.client == nil || state.transport == nil ||
		state.capability == nil || ctx == nil ||
		!validMessageFidelityForMode(state.mode, message.Fidelity()) {
		return milter.Result{}, &milter.Error{Class: milter.FailureContract}
	}
	defer func() {
		result.Domains = observedDomains(state, message)
	}()
	signingDomain := state.domain
	if state.mode == modeOriginator {
		var err error
		var applicable bool
		signingDomain, applicable, err = state.signingDomain(message)
		if err != nil {
			return milter.Result{}, err
		}
		if !applicable {
			var skip milter.NullSenderSkip
			if message.NullReversePath() {
				_, skip = state.nullSenderDomain(message)
			}
			return milter.Result{
				Operation: operationSign, Result: verificationNone,
				Outcome: milter.DispositionContinue, NullSenderSkip: skip,
			}, nil
		}
	}
	request, err := mapMessage(message)
	if err != nil {
		return milter.Result{}, err
	}
	evidence := &operationEvidence{}
	operationContext := httptrace.WithClientTrace(ctx, evidence.trace())
	switch state.mode {
	case modeInbound:
		var reporting *generated.ReportingContext
		if state.authservID != "" {
			reporting = &generated.ReportingContext{AuthservId: state.authservID}
		}
		response, callErr := state.client.ProcessMessageWithResponse(
			operationContext,
			generated.ProcessMessageJSONRequestBody{
				ApiVersion: generated.V1,
				Draft:      generated.DraftIetfDkimDkim2Spec11,
				Message:    request.message,
				Reporting:  reporting,
				Smtp:       request.smtp,
			},
		)
		if callErr != nil {
			return milter.Result{}, classifyCallError(ctx, callErr, evidence)
		}
		return state.mapProcess(response)
	case modeOriginator:
		var nullSender *generated.NullSenderPolicy
		if message.NullReversePath() {
			declaration := generated.NullSenderHeaderFrom
			nullSender = &declaration
		}
		response, callErr := state.client.SignMessageWithResponse(
			operationContext,
			generated.SignMessageJSONRequestBody{
				ApiVersion: generated.V1,
				Draft:      generated.DraftIetfDkimDkim2Spec11,
				Message:    request.message,
				Smtp:       request.smtp,
				Context: generated.SigningContext{
					Tenant: state.tenant, Domain: signingDomain,
				},
				NullSender: nullSender,
			},
		)
		if callErr != nil {
			return milter.Result{}, classifyCallError(ctx, callErr, evidence)
		}
		return mapOperationResponse(response, "sign")
	case modeOrdinaryTransit:
		response, callErr := state.client.ReviseMessageWithResponse(
			operationContext,
			generated.ReviseMessageJSONRequestBody{
				ApiVersion:   generated.V1,
				Draft:        generated.DraftIetfDkimDkim2Spec11,
				Message:      request.message,
				Smtp:         request.smtp,
				IncomingSmtp: request.smtp,
				Context: generated.SigningContext{
					Tenant: state.tenant, Domain: state.domain,
				},
			},
		)
		if callErr != nil {
			return milter.Result{}, classifyCallError(ctx, callErr, evidence)
		}
		return mapRevisionResponse(response, "revise")
	case modePostfixDSN:
		postfixEvidence, ok := message.PostfixDSNEvidence()
		if !ok {
			return milter.Result{}, &milter.Error{Class: milter.FailureContract}
		}
		defer postfixEvidence.Clear()
		if state.domainSource != milter.DomainSourceVerifiedEmbedded || state.domain != "" {
			return milter.Result{}, &milter.Error{Class: milter.FailureContract}
		}
		response, callErr := state.client.SignDeliveryStatusWithResponse(
			operationContext,
			generated.SignDeliveryStatusJSONRequestBody{
				ApiVersion: generated.V1,
				Draft:      generated.DraftIetfDkimDkim2Spec11,
				Message:    request.dsnMessage,
				OuterSmtp:  request.smtp,
				Context: generated.DeliveryStatusContext{
					Tenant: state.tenant,
				},
			},
		)
		if callErr != nil {
			return milter.Result{}, classifyCallError(ctx, callErr, evidence)
		}
		return mapDeliveryStatusResponse(response)
	default:
		return milter.Result{}, &milter.Error{Class: milter.FailureContract}
	}
}

// validMessageFidelityForMode confines Postfix-qualified callback bytes to
// the dedicated adapter and preserves the established fidelity elsewhere.
func validMessageFidelityForMode(mode string, fidelity milter.Fidelity) bool {
	if mode == modePostfixDSN {
		return fidelity == milter.FidelityPostfixDSNReconstructedCRLF
	}
	return fidelity == milter.FidelityReconstructedCRLF
}

// observedDomains resolves the same exact operational authority used by the
// selected route while keeping mailbox local parts out of logs.
func observedDomains(state *handlerGuard, message milter.Message) milter.DomainObservation {
	if state == nil {
		return milter.DomainObservation{}
	}
	if state.mode == modeInbound {
		return message.RecipientDomainObservation()
	}
	var signingDomain string
	if state.mode == modePostfixDSN {
		return milter.DomainObservation{}
	}
	if state.mode == modeOrdinaryTransit {
		signingDomain = state.domain
	} else {
		domain, applicable, err := state.signingDomain(message)
		if err != nil || !applicable {
			return milter.DomainObservation{}
		}
		signingDomain = domain
	}
	observation, ok := milter.NewSigningDomainObservation(signingDomain)
	if !ok {
		return milter.DomainObservation{}
	}
	return observation
}

// signingDomain assesses supported reverse-path evidence and resolves one exact
// originator domain without fallback. A null sender fails closed unless the
// trusted-route header_from policy is configured; then the single From
// mailbox domain is the signing domain whatever the domain source, and an
// author that yields no canonical DNS domain is not applicable exactly like
// an unsupported envelope sender.
func (guard *handlerGuard) signingDomain(message milter.Message) (string, bool, error) {
	if guard == nil {
		return "", false, &milter.Error{Class: milter.FailureContract}
	}
	if message.NullReversePath() {
		if guard.mode != modeOriginator || guard.nullSender != milter.NullSenderHeaderFrom {
			return "", false, &milter.Error{Class: milter.FailureContract}
		}
		domain, skip := guard.nullSenderDomain(message)
		return domain, skip == "", nil
	}
	envelopeDomain, applicable := message.SigningDomain()
	if !applicable {
		return "", false, nil
	}
	switch guard.domainSource {
	case milter.DomainSourceStatic:
		if guard.domain == "" {
			return "", false, &milter.Error{Class: milter.FailureContract}
		}
		return guard.domain, true, nil
	case milter.DomainSourceEnvelopeSender:
		return envelopeDomain, true, nil
	default:
		return "", false, &milter.Error{Class: milter.FailureContract}
	}
}

// nullSenderDomain classifies one null-sender message under the header_from
// policy. Messages carrying DKIM2 protocol fields, RFC 3464 delivery-status
// reports, an undecidable Content-Type, an unusable author, or an
// unsupported recipient path are skipped with a closed reason; delivery-status
// notifications stay on the dedicated Section 16 route.
func (guard *handlerGuard) nullSenderDomain(message milter.Message) (string, milter.NullSenderSkip) {
	domain, skip := message.HeaderFromNullSenderDomain()
	if skip != "" {
		return "", skip
	}
	if !message.SupportsSigningEnvelope() {
		return "", milter.NullSenderSkipEnvelopeUnsupported
	}
	return domain, ""
}

// privateState returns the retained state only within the daemon package.
func (h *Handler) privateState() *handlerGuard {
	if h == nil || h.state == nil {
		return nil
	}
	return h.state.guard
}

// Close prevents new operations and releases pooled daemon connections.
func (h *Handler) Close() error {
	state := h.privateState()
	if state == nil {
		return nil
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed {
		return nil
	}
	state.closed = true
	if state.transport != nil {
		state.transport.CloseIdleConnections()
	}
	state.client = nil
	state.transport = nil
	state.capability = nil
	state.mode = ""
	state.tenant = ""
	state.domain = ""
	state.domainSource = ""
	state.nullSender = ""
	state.dsnDomain = ""
	state.authservID = ""
	return nil
}

// String returns a content-free handler diagnostic.
func (Handler) String() string { return redactedHandler }

// GoString returns a content-free Go representation.
func (h Handler) GoString() string { return h.String() }

// Format prevents formatting from traversing tenant and reporting identity.
func (h Handler) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, h.String())
}

// MarshalJSON rejects handler serialization.
func (Handler) MarshalJSON() ([]byte, error) { return nil, &Error{} }

// MarshalText rejects handler text serialization.
func (Handler) MarshalText() ([]byte, error) { return nil, &Error{} }

// String returns a content-free private handler-state diagnostic.
func (handlerState) String() string { return redactedHandler }

// GoString returns a content-free private handler-state representation.
func (state handlerState) GoString() string { return state.String() }

// Format prevents nested formatting from traversing retained request identity.
func (state handlerState) Format(output fmt.State, _ rune) {
	_, _ = io.WriteString(output, state.String())
}

// MarshalJSON rejects private handler-state serialization.
func (handlerState) MarshalJSON() ([]byte, error) { return nil, &Error{} }

// MarshalText rejects private handler-state text serialization.
func (handlerState) MarshalText() ([]byte, error) { return nil, &Error{} }

// String returns a content-free private handler-guard diagnostic.
func (handlerGuard) String() string { return redactedHandler }

// GoString returns a content-free private handler-guard representation.
func (guard handlerGuard) GoString() string { return guard.String() }

// Format prevents guard dereferencing from traversing retained request identity.
func (guard handlerGuard) Format(output fmt.State, _ rune) {
	_, _ = io.WriteString(output, guard.String())
}

// MarshalJSON rejects private handler-guard serialization.
func (handlerGuard) MarshalJSON() ([]byte, error) { return nil, &Error{} }

// MarshalText rejects private handler-guard text serialization.
func (handlerGuard) MarshalText() ([]byte, error) { return nil, &Error{} }

type mappedRequest struct {
	message    generated.MessageInput
	dsnMessage generated.DSNMessageInput
	smtp       generated.SMTPInput
}

// mapMessage creates only generated DTOs and preserves admitted bytes.
func mapMessage(message milter.Message) (mappedRequest, error) {
	raw := message.Raw()
	reverse := message.ReversePath()
	recipients := message.Recipients()
	defer clearMessageCopies(raw, reverse, recipients)
	if len(raw) == 0 {
		return mappedRequest{}, &milter.Error{Class: milter.FailureFidelity}
	}
	rawValue, err := wire.NewProtectedString(base64.StdEncoding.EncodeToString(raw))
	if err != nil {
		return mappedRequest{}, &milter.Error{Class: milter.FailureContract}
	}
	smtp, err := mapSMTPInput(reverse, recipients)
	if err != nil {
		return mappedRequest{}, err
	}
	var fidelity *generated.MessageInputFidelity
	switch message.Fidelity() {
	case milter.FidelityReconstructedCRLF:
		value := generated.MilterReconstructedCrlf
		fidelity = &value
	case milter.FidelityPostfixDSNReconstructedCRLF:
	default:
		return mappedRequest{}, &milter.Error{Class: milter.FailureFidelity}
	}
	return mappedRequest{
		message: generated.MessageInput{
			Fidelity: fidelity, RawRfc5322Base64: rawValue,
		},
		dsnMessage: generated.DSNMessageInput{RawRfc5322Base64: rawValue},
		smtp:       smtp,
	}, nil
}

// mapSMTPInput maps one exact UTF-8 SMTP envelope into protected generated DTOs.
func mapSMTPInput(reverse []byte, recipients [][]byte) (generated.SMTPInput, error) {
	if !utf8.Valid(reverse) || len(recipients) == 0 {
		return generated.SMTPInput{}, &milter.Error{Class: milter.FailureFidelity}
	}
	reverseValue, err := wire.NewProtectedString(string(reverse))
	if err != nil {
		return generated.SMTPInput{}, &milter.Error{Class: milter.FailureFidelity}
	}
	recipientValues := make([]wire.ProtectedString, len(recipients))
	for index := range recipients {
		if !utf8.Valid(recipients[index]) {
			return generated.SMTPInput{}, &milter.Error{Class: milter.FailureFidelity}
		}
		recipientValues[index], err = wire.NewProtectedString(string(recipients[index]))
		if err != nil {
			return generated.SMTPInput{}, &milter.Error{Class: milter.FailureFidelity}
		}
	}
	return generated.SMTPInput{MailFrom: reverseValue, RcptTo: recipientValues}, nil
}

// clearMessageCopies erases every temporary byte copy created by DTO mapping.
func clearMessageCopies(raw, reverse []byte, recipients [][]byte) {
	clear(raw)
	clear(reverse)
	for index := range recipients {
		clear(recipients[index])
	}
}

// mapProcess validates the complete inbound response and optional reporting.
func (guard *handlerGuard) mapProcess(response *generated.ProcessMessageResponse) (milter.Result, error) {
	if response != nil {
		defer clear(response.Body)
	}
	if response == nil || !validJSONResponseShape(
		response.HTTPResponse,
		response.Body,
		http.StatusOK,
	) {
		return milter.Result{}, &milter.Error{Class: milter.FailureContract}
	}
	var value generated.ProcessResponse
	if !validProcessRequiredMembers(response.Body) ||
		!strictDecodeResponse(response.Body, &value) ||
		!validProcessContract(&value, guard.authservID) ||
		response.JSON200 == nil {
		return milter.Result{}, &milter.Error{Class: milter.FailureContract}
	}
	result, ok := verificationResult(value.Authentication.State)
	if !ok {
		return milter.Result{}, &milter.Error{Class: milter.FailureContract}
	}
	actions := make([]milter.Action, len(value.Actions))
	for index := range value.Actions {
		actions[index] = milter.Action{
			Kind:  milter.ActionKind(value.Actions[index].Type),
			Name:  string(value.Actions[index].Name),
			Value: value.Actions[index].Value,
		}
	}
	return milter.Result{
		Operation: operationProcess, Result: result,
		Outcome: milter.Disposition(value.Disposition), Actions: actions,
		TemporaryKey: value.Disposition == generated.DispositionTempfail &&
			value.Authentication.State == generated.TEMPERROR &&
			value.Authentication.PrimaryReason == generated.AuthenticationResultPrimaryReasonProviderTemporary,
	}, nil
}

// mapOperationResponse validates one sign response including its raw JSON envelope.
func mapOperationResponse(
	response *generated.SignMessageResponse,
	operation string,
) (milter.Result, error) {
	if response != nil {
		defer clear(response.Body)
	}
	if validNoContentSignResponse(response) {
		if operation != operationSign {
			return milter.Result{}, &milter.Error{Class: milter.FailureContract}
		}
		return milter.Result{
			Operation: operationSign, Result: verificationNone,
			Outcome: milter.DispositionContinue,
		}, nil
	}
	if response == nil || !validJSONResponseShape(
		response.HTTPResponse,
		response.Body,
		http.StatusOK,
	) {
		return milter.Result{}, &milter.Error{Class: milter.FailureContract}
	}
	var value generated.OperationResponse
	if response.JSON200 == nil || !validOperationRequiredMembers(response.Body) ||
		!strictDecodeResponse(response.Body, &value) {
		return milter.Result{}, &milter.Error{Class: milter.FailureContract}
	}
	return mapOperation(&value, operation)
}

// validNoContentSignResponse validates the authoritative originator no-op response.
func validNoContentSignResponse(response *generated.SignMessageResponse) bool {
	return response != nil && validNoContentRouteResponse(
		response.HTTPResponse, response.Body, response.JSON200 != nil, routeSign,
	) && !headerNamePresent(response.HTTPResponse.Header, unsignedReasonHeader)
}

// unsignedReasonHeader names the closed reason of a delivery-status report
// that leaves unsigned.
const unsignedReasonHeader = "X-DKIM2-Unsigned-Reason"

// validNoContentDeliveryStatusResponse validates the delivery-status
// "not DKIM2 signed" response bound to the dedicated DSN route: the exact 204
// envelope plus exactly one X-DKIM2-Unsigned-Reason from the closed OpenAPI
// vocabulary (the unsigned-original compatibility policy, or a report that
// Draft-09 Section 16.2 or Sections 11 and 12.4 forbid signing).
func validNoContentDeliveryStatusResponse(response *generated.SignDeliveryStatusResponse) bool {
	if response == nil || !validNoContentRouteResponse(
		response.HTTPResponse, response.Body, response.JSON200 != nil, routeDeliveryStatus,
	) {
		return false
	}
	values := response.HTTPResponse.Header.Values(unsignedReasonHeader)
	if len(values) != 1 {
		return false
	}
	switch values[0] {
	case "unsigned_original", "delivery_status_identity_unavailable", "delivery_status_from_not_authentic":
		return true
	default:
		return false
	}
}

// validNoContentRouteResponse is the single no-content acceptance rule: the
// exact OpenAPI 204 transport envelope bound to the generated POST route that
// produced it.
func validNoContentRouteResponse(response *http.Response, body []byte, hasJSONDocument bool, route string) bool {
	return validNoContentResponseShape(response, body, hasJSONDocument) &&
		validNoContentRequest(response.Request, route)
}

// validNoContentResponseShape enforces the exact OpenAPI 204 transport envelope.
func validNoContentResponseShape(response *http.Response, body []byte, hasJSONDocument bool) bool {
	if response == nil || response.StatusCode != http.StatusNoContent ||
		response.Request == nil || len(body) != 0 || hasJSONDocument ||
		response.ContentLength != 0 || !response.Close ||
		response.ProtoMajor != 1 || response.ProtoMinor != 1 ||
		len(response.TransferEncoding) != 0 || len(response.Trailer) != 0 {
		return false
	}
	header := response.Header
	if len(header.Values("Cache-Control")) != 1 ||
		header.Get("Cache-Control") != cacheControlNoStore ||
		len(header.Values("Connection")) != 1 ||
		header.Get("Connection") != connectionClose ||
		len(header.Values("Content-Length")) != 0 ||
		len(header.Values("Content-Type")) != 0 ||
		len(header.Values("X-Content-Type-Options")) != 0 ||
		headerNamePresent(header, "Transfer-Encoding") ||
		headerNamePresent(header, "Trailer") {
		return false
	}
	dateValues := header.Values("Date")
	if len(dateValues) == 0 {
		return true
	}
	if len(dateValues) != 1 {
		return false
	}
	parsed, err := time.Parse(http.TimeFormat, dateValues[0])
	return err == nil && parsed.Format(http.TimeFormat) == dateValues[0]
}

// validNoContentRequest binds a bodyless result to its generated POST route.
func validNoContentRequest(request *http.Request, route string) bool {
	return request != nil && request.Method == http.MethodPost &&
		request.URL != nil && request.URL.Path == route &&
		request.URL.RawQuery == "" && request.URL.Fragment == ""
}

// headerNamePresent reports any case-insensitive spelling of one response field.
func headerNamePresent(header http.Header, name string) bool {
	for current := range header {
		if strings.EqualFold(current, name) {
			return true
		}
	}
	return false
}

// mapOperationResponse validates one revise response including its raw JSON envelope.
func mapRevisionResponse(
	response *generated.ReviseMessageResponse,
	operation string,
) (milter.Result, error) {
	if response != nil {
		defer clear(response.Body)
	}
	if response == nil || !validJSONResponseShape(
		response.HTTPResponse,
		response.Body,
		http.StatusOK,
	) {
		return milter.Result{}, &milter.Error{Class: milter.FailureContract}
	}
	var value generated.OperationResponse
	if response.JSON200 == nil || !validOperationRequiredMembers(response.Body) ||
		!strictDecodeResponse(response.Body, &value) {
		return milter.Result{}, &milter.Error{Class: milter.FailureContract}
	}
	return mapOperation(&value, operation)
}

// mapDeliveryStatusResponse validates one dedicated DSN response including
// its exact generated-client HTTP envelope. A valid 204 means the daemon
// decided the report cannot be DKIM2 signed for one closed reason: Postfix
// continues without any mutation and delivers the report unsigned. This is
// never a tempfail, so a Draft-09 identity outcome cannot queue a bounce.
func mapDeliveryStatusResponse(
	response *generated.SignDeliveryStatusResponse,
) (milter.Result, error) {
	if response != nil {
		defer clear(response.Body)
	}
	if validNoContentDeliveryStatusResponse(response) {
		return milter.Result{
			Operation: operationDSNSign, Result: verificationNone,
			Outcome: milter.DispositionContinue,
		}, nil
	}
	if response == nil || !validJSONResponseShape(
		response.HTTPResponse,
		response.Body,
		http.StatusOK,
	) {
		return milter.Result{}, &milter.Error{Class: milter.FailureContract}
	}
	var value generated.OperationResponse
	if response.JSON200 == nil || !validOperationRequiredMembers(response.Body) ||
		!strictDecodeResponse(response.Body, &value) {
		return milter.Result{}, &milter.Error{Class: milter.FailureContract}
	}
	return mapOperation(&value, operationDSNSign)
}

// validOperationRequiredMembers proves presence of every required response member.
func validOperationRequiredMembers(body []byte) bool {
	document, ok := requiredJSONObject(
		body,
		"actions", "api_version", "disposition", "draft", "operation", "result",
	)
	if !ok {
		return false
	}
	var actions []json.RawMessage
	if err := json.Unmarshal(document["actions"], &actions); err != nil {
		return false
	}
	for _, action := range actions {
		if _, ok := requiredJSONObject(action, "name", "type", "value"); !ok {
			return false
		}
	}
	return true
}

// validProcessRequiredMembers proves every required nested process member exists.
func validProcessRequiredMembers(body []byte) bool {
	document, ok := requiredJSONObject(
		body,
		"actions", "api_version", "disposition", "draft", "policy", "replay",
		"authentication", "verification",
	)
	if !ok || !validActionMembers(document["actions"]) ||
		!validVerificationMembers(document["verification"]) ||
		!validPolicyMembers(document["policy"]) {
		return false
	}
	if _, authOK := requiredJSONObject(document["authentication"], "primary_reason", "state"); !authOK {
		return false
	}
	if _, replayOK := requiredJSONObject(document["replay"], "class"); !replayOK {
		return false
	}
	return validDeliveryStatusMembers(document["delivery_status"])
}

// validDeliveryStatusMembers proves the optional received delivery-status
// member is either absent or complete. A partially populated projection would
// decode into an ambiguous zero value, so it is refused before typed decoding.
func validDeliveryStatusMembers(value json.RawMessage) bool {
	if len(value) == 0 {
		return true
	}
	_, ok := requiredJSONObject(
		value,
		"structure", "embedded", "outer_alignment",
		"recipient_linkage", "local_hop", "propagation",
	)
	return ok
}

// validActionMembers proves every present action has its complete discriminator.
func validActionMembers(data []byte) bool {
	var actions []json.RawMessage
	if err := json.Unmarshal(data, &actions); err != nil {
		return false
	}
	for _, action := range actions {
		if _, ok := requiredJSONObject(action, "name", "type", "value"); !ok {
			return false
		}
	}
	return true
}

// validVerificationMembers proves presence through checks, targets, and key policy.
func validVerificationMembers(data []byte) bool {
	document, ok := requiredJSONObject(
		data,
		"checks", "custody_structure", "historical_content",
		"historical_signatures", "primary_reason", "scope", "signature_sets", "state",
	)
	if !ok {
		return false
	}
	var checks []json.RawMessage
	if err := json.Unmarshal(document["checks"], &checks); err != nil {
		return false
	}
	for _, check := range checks {
		if _, valid := requiredJSONObject(check, "class", "reason"); !valid {
			return false
		}
	}
	var signatures []json.RawMessage
	if err := json.Unmarshal(document["signature_sets"], &signatures); err != nil {
		return false
	}
	for _, signature := range signatures {
		fields, valid := requiredJSONObject(
			signature,
			"algorithm", "reason", "status",
		)
		if !valid || !validOptionalJSONMember(fields, "selector") {
			return false
		}
	}
	if target, present := document["target"]; present {
		if _, valid := requiredJSONObject(target, "instance", "sequence"); !valid {
			return false
		}
	}
	return true
}

// validPolicyMembers proves presence through feedback, findings, and booleans.
func validPolicyMembers(data []byte) bool {
	document, ok := requiredJSONObject(
		data,
		"feedback",
		"findings", "mode", "primary_reason", "verdict",
	)
	if !ok {
		return false
	}
	if _, valid := requiredJSONObject(
		document["feedback"],
		"history_coverage", "relay_required", "requested",
	); !valid {
		return false
	}
	var feedback map[string]json.RawMessage
	if err := json.Unmarshal(document["feedback"], &feedback); err != nil ||
		!validOptionalJSONMember(feedback, "relay_sequence") {
		return false
	}
	var findings []json.RawMessage
	if err := json.Unmarshal(document["findings"], &findings); err != nil {
		return false
	}
	for _, finding := range findings {
		fields, valid := requiredJSONObject(finding, "reason", "severity")
		if !valid || !validOptionalJSONMember(fields, "sequence") {
			return false
		}
	}
	return true
}

// validOptionalJSONMember rejects explicit null for a present non-nullable member.
func validOptionalJSONMember(document map[string]json.RawMessage, name string) bool {
	value, present := document[name]
	return !present || len(value) != 0 && !bytes.Equal(bytes.TrimSpace(value), []byte("null"))
}

// requiredJSONObject rejects absent and explicit-null required members.
func requiredJSONObject(
	data []byte,
	required ...string,
) (map[string]json.RawMessage, bool) {
	var document map[string]json.RawMessage
	if len(data) == 0 || json.Unmarshal(data, &document) != nil || document == nil {
		return nil, false
	}
	for _, name := range required {
		value, present := document[name]
		if !present || len(value) == 0 || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, false
		}
	}
	return document, true
}

// mapOperation validates a generated sign or revise response.
func mapOperation(
	value *generated.OperationResponse,
	operation string,
) (milter.Result, error) {
	if value == nil ||
		value.ApiVersion != generated.V1 ||
		value.Draft != generated.DraftIetfDkimDkim2Spec11 ||
		string(value.Operation) != operation ||
		!value.Operation.Valid() || !value.Result.Valid() ||
		!value.Disposition.Valid() || value.Actions == nil ||
		len(value.Actions) > 3 {
		return milter.Result{}, &milter.Error{Class: milter.FailureContract}
	}
	actions := make([]milter.Action, len(value.Actions))
	aggregate := 0
	for index := range value.Actions {
		current := value.Actions[index]
		frameBytes := len(current.Name) + len(current.Value) + 3
		aggregate += frameBytes
		if !current.Type.Valid() || !current.Name.Valid() ||
			current.Value == "" || strings.ContainsAny(current.Value, "\r\n\x00") ||
			int64(frameBytes) > resource.MilterActionFrameBytes ||
			int64(aggregate) > resource.MilterActionAggregateBytes {
			return milter.Result{}, &milter.Error{Class: milter.FailureContract}
		}
		actions[index] = milter.Action{
			Kind: milter.ActionKind(current.Type),
			Name: string(current.Name), Value: current.Value,
		}
	}
	return milter.Result{
		Operation: operation, Result: string(value.Result),
		Outcome: milter.Disposition(value.Disposition), Actions: actions,
	}, nil
}

// validJSONResponseShape enforces the exact successful generated-client envelope.
func validJSONResponseShape(response *http.Response, body []byte, status int) bool {
	if response == nil || response.StatusCode != status || response.Request == nil ||
		len(body) == 0 || int64(len(body)) > resource.DaemonResponseBytes ||
		response.ContentLength >= 0 && response.ContentLength != int64(len(body)) {
		return false
	}
	contentTypes := response.Header.Values("Content-Type")
	if len(contentTypes) != 1 {
		return false
	}
	mediaType, parameters, err := mime.ParseMediaType(contentTypes[0])
	return err == nil && mediaType == "application/json" && len(parameters) == 0
}

// strictDecodeResponse rejects duplicate, unknown, trailing, or excessively nested JSON.
func strictDecodeResponse(body []byte, destination any) bool {
	if destination == nil || len(body) == 0 || !utf8.Valid(body) ||
		!validateJSONMembers(body) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return false
	}
	var trailing any
	return errors.Is(decoder.Decode(&trailing), io.EOF)
}

// validateJSONMembers rejects duplicate object members and excessive nesting.
func validateJSONMembers(body []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if !consumeJSONValue(decoder, 1) {
		return false
	}
	var trailing any
	return errors.Is(decoder.Decode(&trailing), io.EOF)
}

// consumeJSONValue validates one JSON value recursively within a fixed depth.
func consumeJSONValue(decoder *json.Decoder, depth int) bool {
	if decoder == nil || depth > 32 {
		return false
	}
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	delimiter, structured := token.(json.Delim)
	if !structured {
		return true
	}
	switch delimiter {
	case '{':
		members := make(map[string]struct{})
		for decoder.More() {
			nameToken, nameErr := decoder.Token()
			name, ok := nameToken.(string)
			if nameErr != nil || !ok {
				return false
			}
			if _, duplicate := members[name]; duplicate {
				return false
			}
			members[name] = struct{}{}
			if !consumeJSONValue(decoder, depth+1) {
				return false
			}
		}
		end, endErr := decoder.Token()
		return endErr == nil && end == json.Delim('}')
	case '[':
		for decoder.More() {
			if !consumeJSONValue(decoder, depth+1) {
				return false
			}
		}
		end, endErr := decoder.Token()
		return endErr == nil && end == json.Delim(']')
	default:
		return false
	}
}

// validProcessContract validates every closed nested response fact and bound.
func validProcessContract(value *generated.ProcessResponse, authservID string) bool {
	if value == nil || value.ApiVersion != generated.V1 ||
		value.Draft != generated.DraftIetfDkimDkim2Spec11 ||
		!value.Disposition.Valid() || value.Actions == nil ||
		!validProcessReportAction(value, authservID) ||
		!validAuthenticationContract(value.Authentication) ||
		!validVerificationContract(value.Verification) ||
		!validPolicyContract(value.Policy) || !value.Replay.Class.Valid() ||
		!validDeliveryStatusContract(value.DeliveryStatus) ||
		!validProcessOutcomeMatrix(value) || !validNoneContract(value) {
		return false
	}
	return true
}

// validNoneContract admits the Draft-09 Section 14.1 NONE state (no DKIM2
// field of either family) only in its exact closed shape: no verification
// evidence, a non-terminal continue policy with reason none, replay
// not_checked, and no projection. Any member that claims NONE without the
// complete shape fails closed. The report action is bound separately by
// validProcessReportAction.
func validNoneContract(value *generated.ProcessResponse) bool {
	marked := value.Verification.State == generated.NONE || value.Authentication.State == generated.NONE ||
		value.Policy.PrimaryReason == generated.PolicyReasonNone
	for _, finding := range value.Policy.Findings {
		marked = marked || finding.Reason == generated.PolicyReasonNone
	}
	if !marked {
		return true
	}
	return noneVerificationShape(value.Verification) && nonePolicyShape(value.Policy) &&
		value.Authentication.State == generated.NONE &&
		value.Authentication.PrimaryReason == generated.AuthenticationResultPrimaryReasonNone &&
		value.Replay.Class == generated.NotChecked && value.Disposition == generated.DispositionContinue &&
		value.VerifierProjection == nil && value.DeliveryStatus == nil
}

// noneVerificationShape reports whether a verification object carries no
// evidence beyond the single protocol classification fact of the NONE state.
func noneVerificationShape(verification generated.VerificationResult) bool {
	return verification.State == generated.NONE && verification.PrimaryReason == generated.VerificationReasonNone &&
		verification.Scope == generated.Current &&
		verification.HistoricalContent == generated.VerificationResultHistoricalContentNotEvaluated &&
		verification.HistoricalSignatures == generated.VerificationResultHistoricalSignaturesNotEvaluated &&
		verification.CustodyStructure == generated.VerificationResultCustodyStructureNotEvaluated &&
		len(verification.Checks) == 1 && verification.Checks[0].Class == generated.VerificationCheckClassProtocol &&
		verification.Checks[0].Reason == generated.VerificationReasonNone &&
		len(verification.SignatureSets) == 0 && verification.Target == nil
}

// nonePolicyShape reports whether a policy object is the fixed non-terminal
// continue/none object of the NONE state, which is never policy-evaluated.
func nonePolicyShape(policy generated.PolicyResult) bool {
	return policy.Mode.Valid() && policy.Verdict == generated.PolicyResultVerdictContinue &&
		policy.PrimaryReason == generated.PolicyReasonNone &&
		!policy.Feedback.Requested && !policy.Feedback.RelayRequired && policy.Feedback.RelaySequence == nil &&
		policy.Feedback.HistoryCoverage == generated.PolicyFeedbackHistoryCoverageNotEvaluated &&
		len(policy.Findings) == 1 && policy.Findings[0].Reason == generated.PolicyReasonNone &&
		policy.Findings[0].Severity == generated.Info && policy.Findings[0].Sequence == nil
}

// validDeliveryStatusContract validates the optional received delivery-status
// projection. The member is informational for this adapter and never changes an
// action, disposition, or Authentication-Results value, but an unknown value in
// any of its closed vocabularies is contract drift and fails closed.
func validDeliveryStatusContract(value *generated.DeliveryStatusProjection) bool {
	if value == nil {
		return true
	}
	return value.Structure.Valid() && value.Embedded.Valid() &&
		value.OuterAlignment.Valid() && value.RecipientLinkage.Valid() &&
		value.LocalHop.Valid() && value.Propagation.Valid()
}

// validProcessReportAction proves the daemon owns the exact configured report.
func validProcessReportAction(
	value *generated.ProcessResponse,
	authservID string,
) bool {
	if value == nil || authservID == "" ||
		(value.Disposition != generated.DispositionAccept &&
			value.Disposition != generated.DispositionContinue) {
		return value != nil && len(value.Actions) == 0
	}
	result, ok := verificationResult(value.Authentication.State)
	if len(value.Actions) != 1 {
		return false
	}
	report, reportOK := authresults.Parse(value.Actions[0].Value)
	return ok && reportOK && report.MatchesReason(string(value.Authentication.PrimaryReason)) && len(value.Actions) == 1 &&
		value.Actions[0].Type == generated.AddHeader &&
		value.Actions[0].Name == generated.AuthenticationResults &&
		report.Matches(authservID, result)
}

// validProcessOutcomeMatrix preserves the daemon replay coordinator contract.
func validProcessOutcomeMatrix(value *generated.ProcessResponse) bool {
	if value == nil {
		return false
	}
	if !authresults.LocalPassConsistent(string(value.Verification.State), string(value.Authentication.State),
		string(value.Policy.Mode), string(value.Policy.Verdict), string(value.Policy.PrimaryReason),
		value.Verification.PrimaryReason == generated.VerificationReasonNone && value.Authentication.PrimaryReason == generated.AuthenticationResultPrimaryReasonNone,
		len(value.Policy.Findings), func(i int) (string, string, bool) {
			f := value.Policy.Findings[i]
			return string(f.Reason), string(f.Severity), f.Sequence != nil
		}) {
		return false
	}
	switch value.Replay.Class {
	case generated.Disabled, generated.FirstSeen, generated.Exploded, generated.NotEligible:
		return value.Verification.State == generated.PASS &&
			value.Authentication.State == generated.PASS &&
			value.Authentication.PrimaryReason == generated.AuthenticationResultPrimaryReasonNone &&
			string(value.Disposition) == string(value.Policy.Verdict)
	case generated.Replayed:
		return value.Disposition == generated.DispositionReject &&
			value.Verification.State == generated.PASS &&
			value.Authentication.State == generated.FAIL &&
			value.Authentication.PrimaryReason == generated.AuthenticationResultPrimaryReasonDuplicateMessageWithoutExploded
	case generated.Indeterminate:
		return value.Disposition == generated.DispositionTempfail &&
			value.Verification.State == generated.PASS &&
			value.Authentication.State == generated.TEMPERROR &&
			(value.Authentication.PrimaryReason == generated.AuthenticationResultPrimaryReasonReplayIndeterminate ||
				value.Authentication.PrimaryReason == generated.AuthenticationResultPrimaryReasonReplayEvidenceUnavailable)
	case generated.NotChecked:
		return (value.Verification.State != generated.PASS ||
			value.Policy.Verdict != generated.PolicyResultVerdictAccept) &&
			value.Authentication.State == value.Verification.State &&
			string(value.Authentication.PrimaryReason) == string(value.Verification.PrimaryReason) &&
			string(value.Disposition) == string(value.Policy.Verdict)
	default:
		return false
	}
}

// validAuthenticationContract validates the authoritative final result vocabulary.
func validAuthenticationContract(value generated.AuthenticationResult) bool {
	return value.State.Valid() && value.PrimaryReason.Valid()
}

// validVerificationContract validates the complete generated verification projection.
func validVerificationContract(value generated.VerificationResult) bool {
	if !value.State.Valid() || !value.PrimaryReason.Valid() || !value.Scope.Valid() ||
		!value.HistoricalContent.Valid() || !value.HistoricalSignatures.Valid() ||
		!value.CustodyStructure.Valid() || len(value.Checks) < 1 ||
		len(value.Checks) > 128 || value.SignatureSets == nil ||
		len(value.SignatureSets) > 16 ||
		value.Target != nil &&
			(!canonicalUint64(value.Target.Instance) || !canonicalUint64(value.Target.Sequence)) {
		return false
	}
	if !verificationCoverageCoherent(value.State, value.Scope, value.HistoricalContent, value.HistoricalSignatures) {
		return false
	}
	for _, check := range value.Checks {
		if !check.Class.Valid() || !check.Reason.Valid() {
			return false
		}
	}
	for _, signature := range value.SignatureSets {
		if !signature.Algorithm.Valid() || !signature.Status.Valid() ||
			!signature.Reason.Valid() ||
			!validSignatureSelector(signature.Status, signature.Reason, signature.Selector) {
			return false
		}
	}
	return true
}

// validSignatureSelector admits a bounded selector exactly for every
// non-passing set except an internal-contract fact (Draft-09 Section 14.6
// step 8).
func validSignatureSelector(status generated.SignatureSetResultStatus, reason generated.VerificationReason, selector *string) bool {
	if status == generated.SignatureSetResultStatusPass || reason == generated.VerificationReasonInternalContract {
		return selector == nil
	}
	return selector != nil && len(*selector) >= 1 && len(*selector) <= 253
}

func verificationCoverageCoherent(state generated.VerificationState, scope generated.VerificationResultScope, content generated.VerificationResultHistoricalContent, signatures generated.VerificationResultHistoricalSignatures) bool {
	if state == generated.LOCALPASS {
		return scope == generated.Chain && content == generated.VerificationResultHistoricalContentPartial && signatures == generated.VerificationResultHistoricalSignaturesComplete
	}
	if state == generated.PASS {
		return scope == generated.Chain &&
			content == generated.VerificationResultHistoricalContentComplete &&
			signatures == generated.VerificationResultHistoricalSignaturesComplete
	}
	return scope == generated.Current && content == generated.VerificationResultHistoricalContentNotEvaluated && signatures == generated.VerificationResultHistoricalSignaturesNotEvaluated
}

// validPolicyContract validates the complete generated policy projection.
func validPolicyContract(value generated.PolicyResult) bool {
	if !value.Mode.Valid() || !value.Verdict.Valid() || !value.PrimaryReason.Valid() ||
		!value.Feedback.HistoryCoverage.Valid() || len(value.Findings) < 1 ||
		len(value.Findings) > 128 ||
		value.Feedback.RelaySequence != nil && !canonicalUint64(*value.Feedback.RelaySequence) {
		return false
	}
	for _, finding := range value.Findings {
		if !finding.Reason.Valid() || !finding.Severity.Valid() ||
			finding.Sequence != nil && !canonicalUint64(*finding.Sequence) {
			return false
		}
	}
	return true
}

// canonicalUint64 accepts only the OpenAPI canonical decimal representation.
func canonicalUint64(value generated.CanonicalUint64) bool {
	text := value
	if text == "" || len(text) > 20 || len(text) > 1 && text[0] == '0' {
		return false
	}
	_, err := strconv.ParseUint(text, 10, 64)
	return err == nil
}

// verificationResult maps the daemon's closed uppercase vocabulary,
// including the Draft-09 NONE state, to the lowercase report results.
func verificationResult(value generated.VerificationState) (string, bool) {
	switch value {
	case generated.LOCALPASS:
		return "localpass", true
	case generated.PASS:
		return verificationPass, true
	case generated.FAIL:
		return "fail", true
	case generated.PERMERROR:
		return "permerror", true
	case generated.TEMPERROR:
		return "temperror", true
	case generated.NONE:
		return verificationNone, true
	default:
		return "", false
	}
}

// operationEvidence records whether an HTTP operation may have produced effects.
type operationEvidence struct {
	writeStarted    atomic.Bool
	responseStarted atomic.Bool
}

// trace returns bounded callbacks that retain no request or response content.
func (e *operationEvidence) trace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		WroteHeaders: func() {
			if e != nil {
				e.writeStarted.Store(true)
			}
		},
		WroteRequest: func(httptrace.WroteRequestInfo) {
			if e != nil {
				e.writeStarted.Store(true)
			}
		},
		GotFirstResponseByte: func() {
			if e != nil {
				e.responseStarted.Store(true)
			}
		},
	}
}

// classifyCallError distinguishes safe pre-write failure from indeterminate effects.
func classifyCallError(
	ctx context.Context,
	err error,
	evidence *operationEvidence,
) error {
	var typed *milter.Error
	if errors.As(err, &typed) {
		return &milter.Error{Class: typed.Class}
	}
	var syntaxError *json.SyntaxError
	var typeError *json.UnmarshalTypeError
	if errors.As(err, &syntaxError) || errors.As(err, &typeError) {
		return &milter.Error{Class: milter.FailureContract}
	}
	if evidence != nil && (evidence.writeStarted.Load() || evidence.responseStarted.Load()) {
		return &milter.Error{Class: milter.FailureIndeterminate}
	}
	if ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return &milter.Error{Class: milter.FailureTimeout}
	}
	if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
		return &milter.Error{Class: milter.FailureInternal}
	}
	var transportError *url.Error
	if errors.As(err, &transportError) {
		return &milter.Error{Class: milter.FailureUnavailable}
	}
	return &milter.Error{Class: milter.FailureContract}
}

// exactDialer rejects any generated-client authority drift.
func exactDialer(authority string) func(context.Context, string, string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 2 * time.Second, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network string, address string) (net.Conn, error) {
		if network != "tcp" || address != authority {
			return nil, &Error{}
		}
		return dialer.DialContext(ctx, network, address)
	}
}

// editFixedRequest installs only constant transport metadata.
func editFixedRequest(_ context.Context, request *http.Request) error {
	if request == nil || request.URL == nil || request.Header == nil ||
		request.URL.Scheme != "http" || request.URL.User != nil {
		return &Error{}
	}
	request.Header.Set("User-Agent", fixedUserAgent)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", cacheControlNoStore)
	request.Close = false
	return nil
}

// rejectRedirect forbids all redirect following.
func rejectRedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

type responseLimitTransport struct {
	next http.RoundTripper
	max  int64
}

// RoundTrip caps each response body before generated decoding.
func (t responseLimitTransport) RoundTrip(
	request *http.Request,
) (response *http.Response, resultErr error) {
	defer func() {
		if recover() != nil {
			if response != nil && response.Body != nil {
				_ = response.Body.Close()
			}
			response = nil
			resultErr = &Error{}
		}
	}()
	if t.next == nil || t.max < 1 {
		return nil, &Error{}
	}
	response, err := t.next.RoundTrip(request)
	if err != nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, err
	}
	if response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, &Error{}
	}
	restoreProjectedConnectionHeader(response)
	response.Body = &limitedResponseBody{
		reader: io.LimitReader(response.Body, t.max+1),
		body:   response.Body,
		remain: t.max,
	}
	return response, nil
}

// restoreProjectedConnectionHeader preserves an explicit HTTP/1.1 close token
// that net/http projects into Response.Close and removes from Response.Header.
func restoreProjectedConnectionHeader(response *http.Response) {
	if response == nil || response.Header == nil ||
		response.StatusCode != http.StatusNoContent || !response.Close ||
		response.ProtoMajor != 1 || response.ProtoMinor != 1 ||
		len(response.Header.Values("Connection")) != 0 {
		return
	}
	response.Header.Set("Connection", connectionClose)
}

type limitedResponseBody struct {
	reader io.Reader
	body   io.ReadCloser
	remain int64
}

// Read rejects the first byte beyond the operation response cap.
func (b *limitedResponseBody) Read(output []byte) (count int, resultErr error) {
	defer func() {
		if recover() != nil {
			count = 0
			resultErr = &Error{}
		}
	}()
	if b == nil || b.reader == nil || b.remain < 0 {
		return 0, &Error{}
	}
	if b.remain == 0 {
		var probe [1]byte
		count, err := b.reader.Read(probe[:])
		if count != 0 || err == nil {
			return 0, &Error{}
		}
		return 0, err
	}
	if int64(len(output)) > b.remain {
		output = output[:b.remain]
	}
	count, err := b.reader.Read(output)
	b.remain -= int64(count)
	return count, err
}

// Close releases the underlying response stream.
func (b *limitedResponseBody) Close() (resultErr error) {
	defer func() {
		if recover() != nil {
			resultErr = &Error{}
		}
	}()
	if b == nil || b.body == nil {
		return nil
	}
	return b.body.Close()
}

var _ milter.Handler = (*Handler)(nil)
var _ http.RoundTripper = responseLimitTransport{}
