package app

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/croessner/dkim2"
	"github.com/croessner/dkim2/cmd/dkim2d/internal/signingstore"
	"github.com/croessner/dkim2/provider"
)

type deliveryStatusAcquireSpy struct{ calls int }

type deliveryStatusObservation struct {
	stage  string
	result string
}

type deliveryStatusObservationRecorder struct {
	events   []deliveryStatusObservation
	unsigned []string
}

type deliveryStatusCancelingPublicKeys struct {
	cancel context.CancelFunc
	calls  int
}

// LookupPublicKey cancels the active request from inside embedded verification.
func (p *deliveryStatusCancelingPublicKeys) LookupPublicKey(
	ctx context.Context,
	_ dkim2.PublicKeyQuery,
) (dkim2.PublicKeyResult, error) {
	p.calls++
	p.cancel()
	return dkim2.PublicKeyResult{}, ctx.Err()
}

// ObserveDSNEvidence records only the closed diagnostic pair under test.
func (r *deliveryStatusObservationRecorder) ObserveDSNEvidence(stage, result string) {
	r.events = append(r.events, deliveryStatusObservation{stage: stage, result: result})
}

// ObserveDSNUnsigned records one closed unsigned reason.
func (r *deliveryStatusObservationRecorder) ObserveDSNUnsigned(reason string) {
	r.unsigned = append(r.unsigned, reason)
}

// Acquire records forbidden profile access from an invalid DSN evidence request.
func (s *deliveryStatusAcquireSpy) Acquire(context.Context) (SigningLease, error) {
	s.calls++
	return nil, &DomainError{}
}

type deliveryStatusPolicyRecorder struct {
	next     SigningAuthority
	acquires int
	domains  []string
	uses     []signingstore.PolicyUse
}

func (r *deliveryStatusPolicyRecorder) Acquire(ctx context.Context) (SigningLease, error) {
	r.acquires++
	lease, err := r.next.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	return deliveryStatusRecordingLease{next: lease, recorder: r}, nil
}

type deliveryStatusRecordingLease struct {
	next     SigningLease
	recorder *deliveryStatusPolicyRecorder
}

func (l deliveryStatusRecordingLease) ResolvePolicy(
	ctx context.Context,
	tenant string,
	domain string,
	use signingstore.PolicyUse,
	at time.Time,
) (dkim2.SigningProfile, error) {
	l.recorder.domains = append(l.recorder.domains, domain)
	l.recorder.uses = append(l.recorder.uses, use)
	return l.next.ResolvePolicy(ctx, tenant, domain, use, at)
}

func (l deliveryStatusRecordingLease) SignDigest(
	ctx context.Context,
	handle dkim2.PrivateKeyHandle,
	request dkim2.PrivateKeySignRequest,
) (dkim2.PrivateKeySignResult, error) {
	return l.next.SignDigest(ctx, handle, request)
}

// ResolveAnyProfile records and forwards one bounded authority probe.
func (l deliveryStatusRecordingLease) ResolveAnyProfile(
	ctx context.Context,
	tenant string,
	domain string,
	at time.Time,
) error {
	l.recorder.domains = append(l.recorder.domains, domain)
	return l.next.ResolveAnyProfile(ctx, tenant, domain, at)
}

func (l deliveryStatusRecordingLease) Close() error { return l.next.Close() }

type deliveryStatusFixedProfileAuthority struct {
	profile dkim2.SigningProfile
	signs   int
}

func (a *deliveryStatusFixedProfileAuthority) Acquire(context.Context) (SigningLease, error) {
	return a, nil
}

func (a *deliveryStatusFixedProfileAuthority) ResolvePolicy(
	context.Context,
	string,
	string,
	signingstore.PolicyUse,
	time.Time,
) (dkim2.SigningProfile, error) {
	return a.profile, nil
}

func (a *deliveryStatusFixedProfileAuthority) SignDigest(
	context.Context,
	dkim2.PrivateKeyHandle,
	dkim2.PrivateKeySignRequest,
) (dkim2.PrivateKeySignResult, error) {
	a.signs++
	return dkim2.PrivateKeySignResult{}, dkim2.NewTemporaryProviderError()
}

// ResolveAnyProfile reports the fixture profile as local authority.
func (*deliveryStatusFixedProfileAuthority) ResolveAnyProfile(
	context.Context,
	string,
	string,
	time.Time,
) error {
	return nil
}

func (*deliveryStatusFixedProfileAuthority) Close() error { return nil }

// TestNewPostfixDeliveryStatusRequestRejectsUntrustedShapes proves the dedicated
// daemon request cannot be used as a generic null-sender signing wrapper.
func TestNewPostfixDeliveryStatusRequestRejectsUntrustedShapes(t *testing.T) {
	validOuterRecipient := [][]byte{[]byte("<postmaster@example.test>")}
	valid := func() (DeliveryStatusRequest, error) {
		return NewPostfixDeliveryStatusRequest(
			[]byte("From: postmaster@example.test\r\n\r\n"),
			[]byte("<>"),
			validOuterRecipient,
			"tenant-a",
		)
	}
	request, err := valid()
	if err != nil {
		t.Fatalf("NewPostfixDeliveryStatusRequest() error = %v", err)
	}
	if !bytes.Equal(request.OuterReversePath(), []byte("<>")) || len(request.OuterRecipients()) != 1 {
		t.Fatal("valid request did not retain exact outer DSN envelope")
	}
	for _, testCase := range []struct {
		name   string
		mutate func() (DeliveryStatusRequest, error)
	}{
		{
			name: "non-null outer reverse path",
			mutate: func() (DeliveryStatusRequest, error) {
				return NewPostfixDeliveryStatusRequest([]byte("x"), []byte("<sender@example.test>"), validOuterRecipient, "tenant-a")
			},
		},
		{
			name: "multiple outer recipients",
			mutate: func() (DeliveryStatusRequest, error) {
				return NewPostfixDeliveryStatusRequest([]byte("x"), []byte("<>"), [][]byte{[]byte("<one@example.test>"), []byte("<two@example.test>")}, "tenant-a")
			},
		},
		{
			name: "missing raw message",
			mutate: func() (DeliveryStatusRequest, error) {
				return NewPostfixDeliveryStatusRequest(nil, []byte("<>"), validOuterRecipient, "tenant-a")
			},
		},
		{
			name: "missing tenant",
			mutate: func() (DeliveryStatusRequest, error) {
				return NewPostfixDeliveryStatusRequest([]byte("x"), []byte("<>"), validOuterRecipient, "")
			},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			if _, err := testCase.mutate(); err == nil {
				t.Fatal("NewPostfixDeliveryStatusRequest() accepted unsafe request")
			}
		})
	}
}

// TestNewPostfixDeliveryStatusRequestNeedsNoCallerDomain proves the daemon request
// admits only tenant routing before authenticated embedded d= evidence exists.
func TestNewPostfixDeliveryStatusRequestNeedsNoCallerDomain(t *testing.T) {
	request, err := NewPostfixDeliveryStatusRequest(
		[]byte("From: postmaster@example.test\r\n\r\n"),
		[]byte("<>"),
		[][]byte{[]byte("<postmaster@example.test>")},
		"tenant-a",
	)
	if err != nil || request.Tenant() != "tenant-a" {
		t.Fatalf("NewPostfixDeliveryStatusRequest() request=%v error=%v", request, err)
	}
}

// TestSigningServiceRejectsInvalidDSNBeforePolicyAccess proves malformed DSN
// bytes cannot probe a delivery-status profile or private-key source.
func TestSigningServiceRejectsInvalidDSNBeforePolicyAccess(t *testing.T) {
	fixture := newSigningServiceFixture(t)
	spy := &deliveryStatusAcquireSpy{}
	service := &SigningService{
		publicKeys: fixture.publicKeys,
		store:      spy,
		clock:      time.Now,
	}
	request, err := NewPostfixDeliveryStatusRequest(
		[]byte("From: postmaster@example.test\r\n\r\nnot a DSN\r\n"),
		[]byte("<>"),
		[][]byte{[]byte("<alice@example.test>")},
		"tenant-a",
	)
	if err != nil {
		t.Fatal(err)
	}
	result, err := signDeliveryStatusResult(context.Background(), t, service, request)
	if err != nil || !result.Valid() || result.Result() != OperationPermerror ||
		result.Disposition() != OperationReject || spy.calls != 0 {
		t.Fatalf(
			"SignDeliveryStatus() result=%v error=%v policy_calls=%d",
			result, err, spy.calls,
		)
	}
}

// TestSigningServiceRejectsTamperedEmbeddedDomainBeforePolicyAccess proves an
// unauthenticated replacement d= cannot choose a tenant delivery-status
// profile or cause private-key source access.
func TestSigningServiceRejectsTamperedEmbeddedDomainBeforePolicyAccess(t *testing.T) {
	fixture := newSigningServiceFixture(t)
	base, err := NewSigningService(fixture.publicKeys, fixture.runtime, false)
	if err != nil {
		t.Fatal(err)
	}
	base.clock = func() time.Time { return time.Unix(1_700_000_000, 0) }
	authenticated := authenticatedDeliveryStatusRequest(t, base)
	tamperedRaw := bytes.Replace(
		authenticated.RawMessage(),
		[]byte("d="+signingServiceOriginDomain),
		[]byte("d="+signingServiceAlternateDomain),
		1,
	)
	if bytes.Equal(tamperedRaw, authenticated.RawMessage()) {
		t.Fatal("fixture contained no embedded signing domain to tamper")
	}
	tampered, err := NewPostfixDeliveryStatusRequest(
		tamperedRaw,
		authenticated.OuterReversePath(),
		authenticated.OuterRecipients(),
		authenticated.Tenant(),
	)
	if err != nil {
		t.Fatal(err)
	}
	spy := &deliveryStatusAcquireSpy{}
	service := &SigningService{publicKeys: fixture.publicKeys, store: spy, clock: base.clock}
	result, err := signDeliveryStatusResult(context.Background(), t, service, tampered)
	if err != nil || !result.Valid() || result.Result() != OperationPermerror ||
		result.Disposition() != OperationReject || spy.calls != 0 {
		t.Fatalf(
			"SignDeliveryStatus() result=%v error=%v policy_calls=%d",
			result, err, spy.calls,
		)
	}
}

// TestSigningServiceSignsAuthenticatedDeliveryStatus proves the daemon uses a
// real delivery-status policy only after exact embedded evidence succeeds.
func TestSigningServiceSignsAuthenticatedDeliveryStatus(t *testing.T) {
	fixture := newSigningServiceFixture(t)
	service, err := NewSigningService(
		fixture.publicKeys,
		fixture.runtime,
		false,
		signingPolicies{},
	)
	if err != nil {
		t.Fatal(err)
	}
	service.clock = func() time.Time { return time.Unix(1_700_000_000, 0) }
	request := authenticatedDeliveryStatusRequest(t, service)
	recorder := &deliveryStatusPolicyRecorder{next: service.store}
	service.store = recorder
	result, err := signDeliveryStatusResult(context.Background(), t, service, request)
	assertSigningServicePass(t, result, err, signingServiceDSNSelector)
	if slices.ContainsFunc(result.Fields(), func(field CompletedField) bool {
		return bytes.HasPrefix(field.Bytes(), []byte("DKIM2-Signature:")) &&
			(bytes.Contains(field.Bytes(), []byte("donotmodify")) || bytes.Contains(field.Bytes(), []byte("donotexplode")))
	}) {
		t.Fatal("delivery-status signature emitted a flag removed by Draft-07")
	}
	if recorder.acquires != 1 || len(recorder.domains) != 1 ||
		recorder.domains[0] != signingServiceOriginDomain ||
		len(recorder.uses) != 1 || recorder.uses[0] != signingstore.PolicyDeliveryStatus {
		t.Fatalf("derived policy route domains=%v uses=%v acquires=%d", recorder.domains, recorder.uses, recorder.acquires)
	}
}

// TestSigningServiceObservesOneTerminalPrePolicyDSNStage proves success and
// failure each emit once and failure never reaches the datasource authority.
func TestSigningServiceObservesOneTerminalPrePolicyDSNStage(t *testing.T) {
	fixture := newSigningServiceFixture(t)
	service, err := NewSigningService(fixture.publicKeys, fixture.runtime, false)
	if err != nil {
		t.Fatal(err)
	}
	service.clock = func() time.Time { return time.Unix(1_700_000_000, 0) }
	request := authenticatedDeliveryStatusRequest(t, service)
	recorder := &deliveryStatusObservationRecorder{}
	service.attachObservability(recorder)
	result, err := signDeliveryStatusResult(context.Background(), t, service, request)
	assertSigningServicePass(t, result, err, signingServiceDSNSelector)
	if len(recorder.events) != 1 || recorder.events[0] != (deliveryStatusObservation{stage: "authorized", result: "success"}) {
		t.Fatalf("success observations=%v", recorder.events)
	}

	spy := &deliveryStatusAcquireSpy{}
	service.store = spy
	recorder.events = nil
	tamperedRaw := bytes.Replace(request.RawMessage(), []byte("original body"), []byte("private-marker"), 1)
	tampered, err := NewPostfixDeliveryStatusRequest(
		tamperedRaw, request.OuterReversePath(), request.OuterRecipients(), request.Tenant(),
	)
	if err != nil {
		t.Fatal(err)
	}
	result, err = signDeliveryStatusResult(context.Background(), t, service, tampered)
	if err != nil || !result.Valid() || result.Result() != OperationPermerror ||
		result.Disposition() != OperationReject || spy.calls != 0 ||
		len(recorder.events) != 1 || recorder.events[0] != (deliveryStatusObservation{stage: "embedded_verification", result: telemetryResultFailure}) {
		t.Fatalf("failure result=%v err=%v acquire=%d observations=%v", result, err, spy.calls, recorder.events)
	}

	recorder.events = nil
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	result, err = signDeliveryStatusResult(canceled, t, service, request)
	if !errors.Is(err, context.Canceled) || result.Valid() || spy.calls != 0 ||
		len(recorder.events) != 1 || recorder.events[0] != (deliveryStatusObservation{stage: "preflight", result: telemetryResultTemporary}) {
		t.Fatalf("canceled result=%v err=%v acquire=%d observations=%v", result, err, spy.calls, recorder.events)
	}

	recorder.events = nil
	result, err = signDeliveryStatusResult(context.Background(), t, service, DeliveryStatusRequest{})
	if err == nil || result.Valid() || spy.calls != 0 || len(recorder.events) != 1 ||
		recorder.events[0] != (deliveryStatusObservation{stage: "preflight", result: telemetryResultInternal}) {
		t.Fatalf("invalid result=%v err=%v acquire=%d observations=%v", result, err, spy.calls, recorder.events)
	}

	recorder.events = nil
	inFlight, cancelInFlight := context.WithCancel(context.Background())
	cancelingProvider := &deliveryStatusCancelingPublicKeys{cancel: cancelInFlight}
	service.publicKeys = cancelingProvider
	result, err = signDeliveryStatusResult(inFlight, t, service, request)
	if !errors.Is(err, context.Canceled) || result.Valid() || cancelingProvider.calls != 1 || spy.calls != 0 ||
		len(recorder.events) != 1 || recorder.events[0] != (deliveryStatusObservation{stage: "embedded_verification", result: telemetryResultTemporary}) {
		t.Fatalf("in-flight result=%v err=%v lookups=%d acquire=%d observations=%v",
			result, err, cancelingProvider.calls, spy.calls, recorder.events)
	}
}

// TestSigningServiceRefusesUnsignedOriginalByDefault reproduces the queued
// bounce: without an explicit compatibility policy a returned original that
// carries no DKIM2-Signature header field is refused exactly as before, with
// its own closed diagnostic stage and without any profile or key access.
func TestSigningServiceRefusesUnsignedOriginalByDefault(t *testing.T) {
	fixture := newSigningServiceFixture(t)
	spy := &deliveryStatusAcquireSpy{}
	service := &SigningService{publicKeys: fixture.publicKeys, store: spy, clock: time.Now}
	recorder := &deliveryStatusObservationRecorder{}
	service.attachObservability(recorder)
	result, err := signDeliveryStatusResult(context.Background(), t, service, unsignedDeliveryStatusRequest(t))
	if err != nil || !result.Valid() || result.Result() != OperationPermerror ||
		result.Disposition() != OperationReject || len(result.Fields()) != 0 || spy.calls != 0 ||
		len(recorder.events) != 1 ||
		recorder.events[0] != (deliveryStatusObservation{stage: string(dkim2.DSNEvidenceStageEmbeddedUnsigned), result: telemetryResultFailure}) {
		t.Fatalf("result=%v error=%v acquire=%d observations=%v", result, err, spy.calls, recorder.events)
	}
}

// TestSigningServiceContinuesUnsignedOriginalOnlyUnderExplicitPolicy proves
// the continue policy completes without mutation, profile resolution, or key
// access, and records a distinct closed observation.
func TestSigningServiceContinuesUnsignedOriginalOnlyUnderExplicitPolicy(t *testing.T) {
	fixture := newSigningServiceFixture(t)
	spy := &deliveryStatusAcquireSpy{}
	service := &SigningService{
		publicKeys: fixture.publicKeys, store: spy, clock: time.Now,
		policies: signingPolicies{continueUnsignedOriginal: true},
	}
	recorder := &deliveryStatusObservationRecorder{}
	service.attachObservability(recorder)
	assessment, err := service.SignDeliveryStatus(context.Background(), unsignedDeliveryStatusRequest(t))
	if err != nil || !assessment.Valid() || assessment.Applicable() ||
		assessment.Operation() != OperationDeliveryStatus || spy.calls != 0 ||
		len(recorder.events) != 1 ||
		recorder.events[0] != (deliveryStatusObservation{stage: string(dkim2.DSNEvidenceStageEmbeddedUnsigned), result: telemetryResultNotApplicable}) {
		t.Fatalf("assessment=%v error=%v acquire=%d observations=%v", assessment, err, spy.calls, recorder.events)
	}
	if _, applicable := assessment.Result(); applicable {
		t.Fatal("not-applicable delivery-status assessment exposed a result")
	}
	if reason, ok := assessment.UnsignedReason(); !ok || reason != DeliveryStatusUnsignedOriginal ||
		len(recorder.unsigned) != 1 || recorder.unsigned[0] != string(DeliveryStatusUnsignedOriginal) {
		t.Fatalf("unsigned reason=%q ok=%t observations=%v", reason, ok, recorder.unsigned)
	}
}

// TestSigningServiceNeverRelaxesDKIM2OriginalsUnderContinuePolicy proves the
// continue policy applies only to the absence of every DKIM2-Signature field:
// failing, malformed, and structurally invalid reports keep the refusal.
func TestSigningServiceNeverRelaxesDKIM2OriginalsUnderContinuePolicy(t *testing.T) {
	fixture := newSigningServiceFixture(t)
	base, err := NewSigningService(fixture.publicKeys, fixture.runtime, false)
	if err != nil {
		t.Fatal(err)
	}
	base.clock = func() time.Time { return time.Unix(1_700_000_000, 0) }
	authenticated := authenticatedDeliveryStatusRequest(t, base)
	raw := authenticated.RawMessage()
	signatureStart := bytes.Index(raw, []byte("DKIM2-Signature:"))
	signatureEnd := bytes.Index(raw[signatureStart:], []byte("\r\n"))
	if signatureStart < 0 || signatureEnd < 0 {
		t.Fatal("fixture contained no embedded DKIM2-Signature")
	}
	malformed := append(append(append([]byte(nil), raw[:signatureStart]...),
		[]byte("dkim2-signature: malformed")...), raw[signatureStart+signatureEnd:]...)
	for _, testCase := range []struct {
		name  string
		raw   []byte
		stage dkim2.DSNEvidenceStage
	}{
		{name: "failing signature", raw: bytes.Replace(raw, []byte("original body"), []byte("changed body"), 1), stage: dkim2.DSNEvidenceStageEmbeddedVerification},
		{name: "malformed lowercase signature", raw: malformed, stage: dkim2.DSNEvidenceStageEmbeddedVerification},
		{name: "invalid report", raw: []byte("From: postmaster@example.test\r\n\r\nnot a DSN\r\n"), stage: dkim2.DSNEvidenceStageMIMEParse},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			request, requestErr := NewPostfixDeliveryStatusRequest(
				testCase.raw, authenticated.OuterReversePath(), authenticated.OuterRecipients(), authenticated.Tenant(),
			)
			if requestErr != nil {
				t.Fatal(requestErr)
			}
			spy := &deliveryStatusAcquireSpy{}
			service := &SigningService{
				publicKeys: fixture.publicKeys, store: spy, clock: base.clock,
				policies: signingPolicies{continueUnsignedOriginal: true},
			}
			recorder := &deliveryStatusObservationRecorder{}
			service.attachObservability(recorder)
			result, err := signDeliveryStatusResult(context.Background(), t, service, request)
			if err != nil || !result.Valid() || result.Result() != OperationPermerror ||
				result.Disposition() != OperationReject || spy.calls != 0 ||
				len(recorder.events) != 1 ||
				recorder.events[0] != (deliveryStatusObservation{stage: string(testCase.stage), result: telemetryResultFailure}) {
				t.Fatalf("result=%v error=%v acquire=%d observations=%v", result, err, spy.calls, recorder.events)
			}
		})
	}
}

// TestSigningServiceSignsAuthenticatedDeliveryStatusUnderContinuePolicy
// proves the compatibility policy does not change the signing path of an
// authenticated DKIM2 original.
func TestSigningServiceSignsAuthenticatedDeliveryStatusUnderContinuePolicy(t *testing.T) {
	fixture := newSigningServiceFixture(t)
	service, err := NewSigningService(fixture.publicKeys, fixture.runtime, false,
		signingPolicies{continueUnsignedOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	service.clock = func() time.Time { return time.Unix(1_700_000_000, 0) }
	result, err := signDeliveryStatusResult(context.Background(), t, service, authenticatedDeliveryStatusRequest(t, service))
	assertSigningServicePass(t, result, err, signingServiceDSNSelector)
}

// TestSigningPoliciesFromConfigMapsUnsignedOriginalPolicy proves the stable
// configuration leaf reaches the application policy with the reject default.
func TestSigningPoliciesFromConfigMapsUnsignedOriginalPolicy(t *testing.T) {
	document := lifecyclePropagationSnapshot(t, false)
	if signingPoliciesFromConfig(document.Signing().Policies()).continueUnsignedOriginal {
		t.Fatal("omitted unsigned_original policy relaxed the delivery-status operation")
	}
	t.Setenv("DKIM2D_SIGNING_POLICY_DELIVERY_STATUS_UNSIGNED_ORIGINAL", "continue")
	document = lifecyclePropagationSnapshot(t, false)
	if !signingPoliciesFromConfig(document.Signing().Policies()).continueUnsignedOriginal {
		t.Fatal("continue unsigned_original policy did not reach the application")
	}
}

// TestSigningServiceSignsPostfixOrderedDeliveryStatus reproduces the exact
// field order emitted by Postfix bounce(8): its long-standing DSN form places
// Postfix extension fields before Arrival-Date and Original-Recipient after
// Final-Recipient. Only the Postfix-qualified fidelity may admit this form.
func TestSigningServiceSignsPostfixOrderedDeliveryStatus(t *testing.T) {
	fixture := newSigningServiceFixture(t)
	service, err := NewSigningService(fixture.publicKeys, fixture.runtime, false)
	if err != nil {
		t.Fatal(err)
	}
	service.clock = func() time.Time { return time.Unix(1_700_000_000, 0) }
	request := authenticatedDeliveryStatusRequest(t, service)
	postfixRaw := bytes.Replace(
		request.RawMessage(),
		[]byte("Reporting-MTA: dns; "+signingServiceOriginDomain+"\r\n\r\n"+
			"Final-Recipient: rfc822; recipient@"+signingServiceOriginDomain+"\r\n"),
		[]byte("Reporting-MTA: dns; "+signingServiceOriginDomain+"\r\n"+
			"Original-Envelope-Id: synthetic-envid\r\n"+
			"X-Postfix-Queue-ID: synthetic-queue-id\r\n"+
			"X-Postfix-Sender: rfc822; sender@"+signingServiceOriginDomain+"\r\n"+
			"Arrival-Date: Tue, 14 Nov 2023 22:13:20 +0000 (UTC)\r\n\r\n"+
			"Final-Recipient: rfc822; recipient@"+signingServiceOriginDomain+"\r\n"+
			"Original-Recipient: rfc822; recipient@"+signingServiceOriginDomain+"\r\n"),
		1,
	)
	postfixRaw = bytes.Replace(
		postfixRaw,
		[]byte("Action: failed\r\nStatus: 5.1.1\r\n"),
		[]byte("Action: failed\r\nStatus: 5.1.1\r\n"+
			"Diagnostic-Code: smtp; 550 5.1.1 synthetic recipient rejected\r\n"),
		1,
	)
	if bytes.Equal(postfixRaw, request.RawMessage()) {
		t.Fatal("fixture did not acquire the Postfix delivery-status field order")
	}
	for _, raw := range [][]byte{request.RawMessage(), postfixRaw} {
		strict, err := NewSwitchPostDeliveryStatusRequest(raw, request.OuterReversePath(), request.OuterRecipients(), request.Tenant())
		if err != nil {
			t.Fatal(err)
		}
		outcome, err := signDeliveryStatusResult(t.Context(), t, service, strict)
		if bytes.Equal(raw, postfixRaw) {
			if err != nil || outcome.Disposition() != OperationReject || len(outcome.Fields()) != 0 {
				t.Fatal("SwitchPost accepted Postfix field order")
			}
		} else {
			assertSigningServicePass(t, outcome, err, signingServiceDSNSelector)
		}
	}
	postfixRequest, err := NewPostfixDeliveryStatusRequest(
		postfixRaw,
		request.OuterReversePath(),
		request.OuterRecipients(),
		request.Tenant(),
	)
	if err != nil {
		t.Fatal(err)
	}
	result, err := signDeliveryStatusResult(context.Background(), t, service, postfixRequest)
	assertSigningServicePass(t, result, err, signingServiceDSNSelector)
}

// TestSigningServiceSignsPostfixBounceShapeVariants isolates every structural
// transformation performed by bounce(8) from embedded-message verification.
func TestSigningServiceSignsPostfixBounceShapeVariants(t *testing.T) {
	for _, testCase := range []struct {
		name    string
		options postfixBounceShapeOptions
		pass    bool
	}{
		{name: "content descriptions", options: postfixBounceShapeOptions{contentDescriptions: true}, pass: true},
		{name: "message compatibility is not partial", options: postfixBounceShapeOptions{messageFieldOrder: true}},
		{name: "recipient compatibility is not partial", options: postfixBounceShapeOptions{recipientFieldOrder: true}},
		{name: "diagnostic compatibility is not partial", options: postfixBounceShapeOptions{diagnosticFold: true}},
		{name: "embedded return path", options: postfixBounceShapeOptions{embeddedReturnPath: true}, pass: true},
		{name: "combined Postfix shape", options: postfixBounceShapeOptions{
			contentDescriptions: true,
			messageFieldOrder:   true,
			recipientFieldOrder: true,
			diagnosticFold:      true,
			embeddedReturnPath:  true,
		}, pass: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			fixture := newSigningServiceFixture(t)
			service, err := NewSigningService(fixture.publicKeys, fixture.runtime, false)
			if err != nil {
				t.Fatal(err)
			}
			service.clock = func() time.Time { return time.Unix(1_700_000_000, 0) }
			request := authenticatedDeliveryStatusRequest(t, service)
			request = postfixBounceShapeRequest(t, request, testCase.options)
			result, err := signDeliveryStatusResult(context.Background(), t, service, request)
			if testCase.pass {
				assertSigningServicePass(t, result, err, signingServiceDSNSelector)
			} else if err != nil || !result.Valid() || result.Result() != OperationPermerror ||
				result.Disposition() != OperationReject || len(result.Fields()) != 0 {
				t.Fatalf("partial Postfix shape result=%v error=%v", result, err)
			}
		})
	}
}

// TestSigningServiceSignsDualCredentialPostfixBounce proves the combined
// Postfix shape preserves one RSA-plus-Ed25519 embedded signature set.
func TestSigningServiceSignsDualCredentialPostfixBounce(t *testing.T) {
	fixture := newSigningServiceFixtureWithDualCredentials(t, true)
	service, err := NewSigningService(fixture.publicKeys, fixture.runtime, false)
	if err != nil {
		t.Fatal(err)
	}
	service.clock = func() time.Time { return time.Unix(1_700_000_000, 0) }
	request := authenticatedDeliveryStatusRequest(t, service)
	if !bytes.Contains(request.RawMessage(), []byte(signingServiceOriginSelector+":rsa-sha256:")) ||
		!bytes.Contains(request.RawMessage(), []byte(signingServiceOriginEdSelector+":ed25519-sha256:")) {
		t.Fatal("dual-credential fixture omitted one embedded signature tuple")
	}
	request = postfixBounceShapeRequest(t, request, postfixBounceShapeOptions{
		contentDescriptions: true,
		messageFieldOrder:   true,
		recipientFieldOrder: true,
		diagnosticFold:      true,
		embeddedReturnPath:  true,
	})
	result, err := signDeliveryStatusResult(context.Background(), t, service, request)
	assertSigningServicePass(t, result, err, signingServiceDSNSelector)
	fields := result.Fields()
	foundEd := false
	for _, field := range fields {
		if bytes.Contains(field.Bytes(), []byte(signingServiceDSNEdSelector+":ed25519-sha256:")) {
			foundEd = true
		}
	}
	if !foundEd {
		t.Fatal("dual-credential DSN result omitted Ed25519 tuple")
	}
}

type postfixBounceShapeOptions struct {
	contentDescriptions bool
	messageFieldOrder   bool
	recipientFieldOrder bool
	diagnosticFold      bool
	embeddedReturnPath  bool
}

// postfixBounceShapeRequest applies only transformations emitted by the
// Postfix bounce source while retaining the synthetic cryptographic payload.
func postfixBounceShapeRequest(
	t *testing.T,
	request DeliveryStatusRequest,
	options postfixBounceShapeOptions,
) DeliveryStatusRequest {
	t.Helper()
	raw := request.RawMessage()
	if options.contentDescriptions {
		raw = bytes.Replace(raw,
			[]byte("--dsn\r\nContent-Type: text/plain\r\n"),
			[]byte("--dsn\r\nContent-Description: Notification\r\nContent-Type: text/plain; charset=us-ascii\r\n"), 1)
		raw = bytes.Replace(raw,
			[]byte("--dsn\r\nContent-Type: message/delivery-status\r\n"),
			[]byte("--dsn\r\nContent-Description: Delivery report\r\nContent-Type: message/delivery-status\r\n"), 1)
		raw = bytes.Replace(raw,
			[]byte("--dsn\r\nContent-Type: message/rfc822\r\n"),
			[]byte("--dsn\r\nContent-Description: Undelivered Message\r\nContent-Type: message/rfc822\r\n"), 1)
	}
	if options.messageFieldOrder {
		raw = bytes.Replace(raw,
			[]byte("Reporting-MTA: dns; "+signingServiceOriginDomain+"\r\n\r\n"),
			[]byte("Reporting-MTA: dns; "+signingServiceOriginDomain+"\r\n"+
				"Original-Envelope-Id: synthetic+envid=value\r\n"+
				"X-Postfix-Queue-ID: synthetic-queue-id\r\n"+
				"X-Postfix-Sender: rfc822; sender@"+signingServiceOriginDomain+"\r\n"+
				"Arrival-Date: Tue, 14 Nov 2023 22:13:20 +0000 (UTC)\r\n\r\n"), 1)
	}
	if options.recipientFieldOrder {
		raw = bytes.Replace(raw,
			[]byte("Final-Recipient: rfc822; recipient@"+signingServiceOriginDomain+"\r\n"+
				"Action: failed\r\n"),
			[]byte("Final-Recipient: rfc822; recipient@"+signingServiceOriginDomain+"\r\n"+
				"Original-Recipient: rfc822; recipient@"+signingServiceOriginDomain+"\r\n"+
				"Action: failed\r\n"), 1)
	}
	if options.diagnosticFold {
		raw = bytes.Replace(raw,
			[]byte("Status: 5.1.1\r\n\r\n"),
			[]byte("Status: 5.1.1\r\n"+
				"Diagnostic-Code: smtp; 550 5.1.1 synthetic recipient rejected because\r\n"+
				"    this diagnostic line was folded by Postfix\r\n\r\n"), 1)
	}
	if options.embeddedReturnPath {
		// Postfix writes Return-Path as the first embedded field, above the
		// embedded message's own top-placed trace block.
		raw = bytes.Replace(raw,
			[]byte("--dsn\r\nContent-Type: message/rfc822\r\n\r\n"),
			[]byte("--dsn\r\nContent-Type: message/rfc822\r\n\r\nReturn-Path: <sender@"+
				signingServiceOriginDomain+">\r\n"), 1)
		if options.contentDescriptions {
			raw = bytes.Replace(raw,
				[]byte("--dsn\r\nContent-Description: Undelivered Message\r\nContent-Type: message/rfc822\r\n\r\n"),
				[]byte("--dsn\r\nContent-Description: Undelivered Message\r\nContent-Type: message/rfc822\r\n\r\nReturn-Path: <sender@"+
					signingServiceOriginDomain+">\r\n"), 1)
		}
	}
	if bytes.Equal(raw, request.RawMessage()) {
		t.Fatal("Postfix bounce shape fixture did not change")
	}
	result, err := NewPostfixDeliveryStatusRequest(
		raw, request.OuterReversePath(), request.OuterRecipients(), request.Tenant(),
	)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// TestSigningServiceSelectsTwoDerivedDSNDomains proves one daemon instance
// resolves independent delivery_status profiles from authenticated embedded
// d= values without any caller-selected domain.
func TestSigningServiceSelectsTwoDerivedDSNDomains(t *testing.T) {
	fixture := newSigningServiceFixture(t)
	service, err := NewSigningService(fixture.publicKeys, fixture.runtime, false)
	if err != nil {
		t.Fatal(err)
	}
	service.clock = func() time.Time { return time.Unix(1_700_000_000, 0) }
	baseStore := service.store
	for _, testCase := range []struct {
		domain         string
		originSelector string
		dsnSelector    string
	}{
		{domain: signingServiceOriginDomain, originSelector: signingServiceOriginSelector, dsnSelector: signingServiceDSNSelector},
		{domain: signingServiceAlternateDomain, originSelector: signingServiceAlternateOriginSelector, dsnSelector: signingServiceAlternateDSNSelector},
	} {
		t.Run(testCase.domain, func(t *testing.T) {
			service.store = baseStore
			request := authenticatedDeliveryStatusRequestForDomain(
				t, service, testCase.domain, testCase.originSelector,
			)
			recorder := &deliveryStatusPolicyRecorder{next: baseStore}
			service.store = recorder
			result, err := signDeliveryStatusResult(context.Background(), t, service, request)
			assertSigningServicePass(t, result, err, testCase.dsnSelector)
			if recorder.acquires != 1 || len(recorder.domains) != 1 ||
				recorder.domains[0] != testCase.domain || len(recorder.uses) != 1 ||
				recorder.uses[0] != signingstore.PolicyDeliveryStatus {
				t.Fatalf("derived policy route domains=%v uses=%v acquires=%d", recorder.domains, recorder.uses, recorder.acquires)
			}
		})
	}
}

// embeddedOriginal extracts the exact embedded original of a fixture report.
func embeddedOriginal(t *testing.T, request DeliveryStatusRequest) []byte {
	t.Helper()
	raw := request.RawMessage()
	start := bytes.Index(raw, []byte("Content-Type: message/rfc822\r\n\r\n"))
	end := bytes.LastIndex(raw, []byte("\r\n--dsn--\r\n"))
	if start < 0 || end <= start {
		t.Fatal("fixture report has no embedded original")
	}
	return raw[start+len("Content-Type: message/rfc822\r\n\r\n") : end]
}

// assertDeliveryStatusUnsigned requires the mutation-free unsigned
// assessment with one closed reason and its single observation.
func assertDeliveryStatusUnsigned(
	t *testing.T,
	assessment SigningAssessment,
	err error,
	recorder *deliveryStatusObservationRecorder,
	want DeliveryStatusUnsignedReason,
) {
	t.Helper()
	reason, unsigned := assessment.UnsignedReason()
	if err != nil || !assessment.Valid() || assessment.Applicable() || !unsigned || reason != want ||
		len(recorder.unsigned) != 1 || recorder.unsigned[0] != string(want) {
		t.Fatalf("assessment valid=%t applicable=%t reason=%q error=%v observations=%v",
			assessment.Valid(), assessment.Applicable(), reason, err, recorder.unsigned)
	}
}

// TestSigningServiceSignsBounceUnderRecipientProfileNotReportingDomain
// reproduces Draft-09 Section 16.2 on the daemon route. The reported message's
// highest rt= is under profile A (origin.example.test) while reporting_domain
// is B (alternate.example.test). B never signs because it does not
// relaxed-match rt=; a Postfix From MAILER-DAEMON@mx.<A> is signed with A, and
// a From under B leaves the report unsigned as from_not_authentic.
func TestSigningServiceSignsBounceUnderRecipientProfileNotReportingDomain(t *testing.T) {
	fixture := newSigningServiceFixture(t)
	identity, err := dkim2.NewDSNIdentity(signingServiceAlternateDomain)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewSigningService(fixture.publicKeys, fixture.runtime, false,
		signingPolicies{reportingIdentity: identity})
	if err != nil {
		t.Fatal(err)
	}
	service.clock = func() time.Time { return time.Unix(1_700_000_000, 0) }
	baseStore := service.store
	original := embeddedOriginal(t, authenticatedDeliveryStatusRequest(t, service))

	matchingHost := "mx." + signingServiceOriginDomain
	matching := deliveryStatusRequestReportedBy(
		t, signingServiceOriginDomain, "MAILER-DAEMON@"+matchingHost, matchingHost, original,
	)
	recorder := &deliveryStatusPolicyRecorder{next: baseStore}
	service.store = recorder
	result, err := signDeliveryStatusResult(context.Background(), t, service, matching)
	assertSigningServicePass(t, result, err, signingServiceDSNSelector)
	if slices.Contains(recorder.domains, signingServiceAlternateDomain) ||
		len(recorder.domains) != 1 || recorder.domains[0] != signingServiceOriginDomain {
		t.Fatalf("policy route domains=%v", recorder.domains)
	}

	foreignHost := "mx." + signingServiceAlternateDomain
	foreign := deliveryStatusRequestReportedBy(
		t, signingServiceOriginDomain, "MAILER-DAEMON@"+foreignHost, foreignHost, original,
	)
	recorder = &deliveryStatusPolicyRecorder{next: baseStore}
	service.store = recorder
	observations := &deliveryStatusObservationRecorder{}
	service.attachObservability(observations)
	assessment, err := service.SignDeliveryStatus(context.Background(), foreign)
	assertDeliveryStatusUnsigned(t, assessment, err, observations, DeliveryStatusFromNotAuthentic)
	if slices.Contains(recorder.domains, signingServiceAlternateDomain) {
		t.Fatalf("non-matching reporting domain reached the datasource: %v", recorder.domains)
	}
}

// TestSigningServiceLeavesSenderSideBounceUnsigned reproduces the sender-side
// bounce: the highest embedded signature is ours and its rt= is remote, so no
// local delivery_status profile can relaxed-match it (Draft-09 Section 16.2)
// and the report leaves unsigned as identity_unavailable instead of failing.
func TestSigningServiceLeavesSenderSideBounceUnsigned(t *testing.T) {
	fixture := newSigningServiceFixture(t)
	service, err := NewSigningService(fixture.publicKeys, fixture.runtime, false)
	if err != nil {
		t.Fatal(err)
	}
	service.clock = func() time.Time { return time.Unix(1_700_000_000, 0) }
	domain := signingServiceOriginDomain
	remote := "<recipient@remote.example.net>"
	originalRaw := []byte("From: sender@" + domain + "\r\nTo: recipient@remote.example.net\r\n\r\noriginal body\r\n")
	originalRequest, err := NewOperationRequest(
		OperationSign, originalRaw, []byte("<sender@"+domain+">"), [][]byte{[]byte(remote)},
		signingServiceTestTenant, domain, FidelityRawRFC5322,
	)
	if err != nil {
		t.Fatal(err)
	}
	originalAssessment, err := service.Sign(context.Background(), originalRequest)
	if err != nil {
		t.Fatal(err)
	}
	signed, applicable := originalAssessment.Result()
	if !applicable {
		t.Fatal("originator signing was not applicable")
	}
	embedded := insertSigningServiceFields(signed.Fields(), originalRaw)
	outer := []byte("From: MAILER-DAEMON@" + domain + "\r\n" +
		"Content-Type: multipart/report; report-type=delivery-status; boundary=dsn\r\n\r\n" +
		"--dsn\r\nContent-Type: text/plain\r\n\r\nhuman\r\n" +
		"--dsn\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; " + domain + "\r\n\r\nFinal-Recipient: rfc822; recipient@remote.example.net\r\nAction: failed\r\nStatus: 5.1.1\r\n\r\n" +
		"--dsn\r\nContent-Type: message/rfc822\r\n\r\n" + string(embedded) + "\r\n--dsn--\r\n")
	request, err := NewPostfixDeliveryStatusRequest(outer, []byte("<>"), [][]byte{[]byte("<sender@" + domain + ">")}, signingServiceTestTenant)
	if err != nil {
		t.Fatal(err)
	}
	observations := &deliveryStatusObservationRecorder{}
	service.attachObservability(observations)
	assessment, err := service.SignDeliveryStatus(context.Background(), request)
	assertDeliveryStatusUnsigned(t, assessment, err, observations, DeliveryStatusIdentityUnavailable)
}

// TestSigningServiceReportingIdentityKeepsEvidenceGates proves the reporting
// identity never reaches the datasource for a report whose embedded evidence
// fails, and that the unsigned-original policy keeps its own meaning.
func TestSigningServiceReportingIdentityKeepsEvidenceGates(t *testing.T) {
	fixture := newSigningServiceFixture(t)
	identity, err := dkim2.NewDSNIdentity(signingServiceAlternateDomain)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewSigningService(fixture.publicKeys, fixture.runtime, false,
		signingPolicies{reportingIdentity: identity})
	if err != nil {
		t.Fatal(err)
	}
	service.clock = func() time.Time { return time.Unix(1_700_000_000, 0) }
	request := authenticatedDeliveryStatusRequest(t, service)
	tampered, err := NewPostfixDeliveryStatusRequest(
		bytes.Replace(request.RawMessage(), []byte("original body"), []byte("altered body"), 1),
		request.OuterReversePath(), request.OuterRecipients(), request.Tenant(),
	)
	if err != nil {
		t.Fatal(err)
	}
	spy := &deliveryStatusAcquireSpy{}
	service.store = spy
	result, err := signDeliveryStatusResult(context.Background(), t, service, tampered)
	if err != nil || !result.Valid() || result.Result() != OperationPermerror || spy.calls != 0 {
		t.Fatalf("tampered report result=%v error=%v acquires=%d", result, err, spy.calls)
	}
	assessment, err := service.SignDeliveryStatus(context.Background(), unsignedDeliveryStatusRequest(t))
	if err != nil || !assessment.Valid() || spy.calls != 0 {
		t.Fatalf("unsigned original assessment=%t error=%v acquires=%d", assessment.Valid(), err, spy.calls)
	}
	if _, applicable := assessment.Result(); !applicable {
		t.Fatal("reporting identity relaxed the unsigned-original reject default")
	}
}

// TestSigningPoliciesFromConfigMapsReportingIdentity proves the stable
// configuration leaf reaches the application policy and is absent by default.
func TestSigningPoliciesFromConfigMapsReportingIdentity(t *testing.T) {
	document := lifecyclePropagationSnapshot(t, false)
	if signingPoliciesFromConfig(document.Signing().Policies()).reportingIdentity.Valid() {
		t.Fatal("omitted reporting_domain selected a DSN identity")
	}
	t.Setenv("DKIM2D_SIGNING_POLICY_DELIVERY_STATUS_REPORTING_DOMAIN", signingServiceAlternateDomain)
	document = lifecyclePropagationSnapshot(t, false)
	want, err := dkim2.NewDSNIdentity(signingServiceAlternateDomain)
	if err != nil || signingPoliciesFromConfig(document.Signing().Policies()).reportingIdentity != want {
		t.Fatal("reporting_domain did not reach the application")
	}
}

// TestSigningServiceClassifiesDerivedDSNPolicyFailures proves policy lookup
// happens only after authentication and retains fail-closed resolution
// classes. Draft-09 Section 16.2 changed the absent-profile row: a report
// without any matching delivery_status profile now leaves unsigned with the
// identity_unavailable reason instead of being rejected.
func TestSigningServiceClassifiesDerivedDSNPolicyFailures(t *testing.T) {
	fixture := newSigningServiceFixture(t)
	base, err := NewSigningService(fixture.publicKeys, fixture.runtime, false)
	if err != nil {
		t.Fatal(err)
	}
	base.clock = func() time.Time { return time.Unix(1_700_000_000, 0) }
	request := authenticatedDeliveryStatusRequest(t, base)
	for _, testCase := range []struct {
		name        string
		err         error
		unsigned    DeliveryStatusUnsignedReason
		result      OperationResultClass
		disposition OperationDisposition
	}{
		{name: "missing", err: provider.NewError(provider.ErrorCodeNotFound), unsigned: DeliveryStatusIdentityUnavailable},
		{name: "inactive", err: provider.NewError(provider.ErrorCodeInactive), unsigned: DeliveryStatusIdentityUnavailable},
		{name: "malformed profile data", err: provider.NewError(provider.ErrorCodeMalformedData), result: OperationPermerror, disposition: OperationReject},
		{name: "ambiguous", err: provider.NewError(provider.ErrorCodeAmbiguous), result: OperationTemperror, disposition: OperationTempfail},
		{name: "provider unavailable", err: provider.NewError(provider.ErrorCodeUnavailable), result: OperationTemperror, disposition: OperationTempfail},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			service := &SigningService{
				publicKeys: fixture.publicKeys,
				store:      policyFailureAuthority{err: testCase.err},
				clock:      base.clock,
			}
			if testCase.unsigned != "" {
				observations := &deliveryStatusObservationRecorder{}
				service.attachObservability(observations)
				assessment, err := service.SignDeliveryStatus(context.Background(), request)
				assertDeliveryStatusUnsigned(t, assessment, err, observations, testCase.unsigned)
				return
			}
			result, err := signDeliveryStatusResult(context.Background(), t, service, request)
			if err != nil || !result.Valid() || result.Result() != testCase.result ||
				result.Disposition() != testCase.disposition || len(result.Fields()) != 0 {
				t.Fatalf("SignDeliveryStatus() result=%v error=%v", result, err)
			}
		})
	}
}

// TestSigningServiceRejectsMismatchedDerivedDSNProfile proves a datasource
// cannot substitute a profile for any domain other than authenticated d=.
func TestSigningServiceRejectsMismatchedDerivedDSNProfile(t *testing.T) {
	fixture := newSigningServiceFixture(t)
	base, err := NewSigningService(fixture.publicKeys, fixture.runtime, false)
	if err != nil {
		t.Fatal(err)
	}
	base.clock = func() time.Time { return time.Unix(1_700_000_000, 0) }
	request := authenticatedDeliveryStatusRequest(t, base)
	key := newSigningServiceRSAKey(t)
	handle, err := dkim2.NewPrivateKeyHandle([]byte("mismatched-dsn-key"))
	if err != nil {
		t.Fatal(err)
	}
	credential, err := dkim2.NewRSASigningCredential("mismatch", &key.PublicKey, handle)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := dkim2.NewRSASigningProfile("other.example.test", credential)
	if err != nil {
		t.Fatal(err)
	}
	authority := &deliveryStatusFixedProfileAuthority{profile: profile}
	service := &SigningService{publicKeys: fixture.publicKeys, store: authority, clock: base.clock}
	result, err := signDeliveryStatusResult(context.Background(), t, service, request)
	if err != nil || !result.Valid() || result.Result() != OperationPermerror ||
		result.Disposition() != OperationReject || authority.signs != 0 {
		t.Fatalf("SignDeliveryStatus() result=%v error=%v signs=%d", result, err, authority.signs)
	}
}

// signDeliveryStatusResult runs the delivery-status operation and unwraps the
// applicable assessment that every strict-path case must produce. An error is
// returned unchanged together with the zero result.
func signDeliveryStatusResult(
	ctx context.Context,
	t *testing.T,
	service *SigningService,
	request DeliveryStatusRequest,
) (OperationResult, error) {
	t.Helper()
	assessment, err := service.SignDeliveryStatus(ctx, request)
	if err != nil {
		if assessment.Valid() {
			t.Fatal("failed delivery-status operation returned a valid assessment")
		}
		return OperationResult{}, err
	}
	result, ok := assessment.Result()
	if !ok || assessment.Operation() != OperationDeliveryStatus {
		t.Fatal("strict delivery-status operation returned a not-applicable assessment")
	}
	return result, nil
}

func authenticatedDeliveryStatusRequest(t *testing.T, service *SigningService) DeliveryStatusRequest {
	return authenticatedDeliveryStatusRequestForDomain(
		t, service, signingServiceOriginDomain, signingServiceOriginSelector,
	)
}

func authenticatedDeliveryStatusRequestForDomain(
	t *testing.T,
	service *SigningService,
	domain string,
	originSelector string,
) DeliveryStatusRequest {
	t.Helper()
	originalRaw := []byte("From: sender@" + domain + "\r\nTo: recipient@" + domain + "\r\n\r\noriginal body\r\n")
	originalRecipients := [][]byte{[]byte("<recipient@" + domain + ">")}
	originalRequest, err := NewOperationRequest(
		OperationSign,
		originalRaw,
		[]byte("<sender@"+domain+">"),
		originalRecipients,
		signingServiceTestTenant,
		domain,
		FidelityRawRFC5322,
	)
	if err != nil {
		t.Fatal(err)
	}
	originalAssessment, err := service.Sign(context.Background(), originalRequest)
	if err != nil {
		t.Fatal(err)
	}
	original, applicable := originalAssessment.Result()
	if !applicable {
		t.Fatal("originator signing was not applicable")
	}
	assertSigningServicePass(t, original, nil, originSelector)
	embedded := insertSigningServiceFields(original.Fields(), originalRaw)
	return deliveryStatusRequestAround(t, domain, embedded)
}

// unsignedDeliveryStatusRequest reproduces a Postfix bounce for inbound
// internet mail whose returned original carries only DKIM1 evidence and no
// DKIM2-Signature header field at all.
func unsignedDeliveryStatusRequest(t *testing.T) DeliveryStatusRequest {
	t.Helper()
	domain := signingServiceOriginDomain
	embedded := []byte("From: sender@" + domain + "\r\nTo: recipient@" + domain + "\r\n" +
		"DKIM-Signature: v=1; a=rsa-sha256; d=" + domain + "; s=legacy; h=from:to; bh=AAAA; b=AAAA\r\n" +
		"Subject: inbound\r\n\r\noriginal body\r\n")
	return deliveryStatusRequestAround(t, domain, embedded)
}

// deliveryStatusRequestAround wraps one exact embedded original in the
// shared synthetic RFC 6522 report addressed to its original sender.
func deliveryStatusRequestAround(t *testing.T, domain string, embedded []byte) DeliveryStatusRequest {
	t.Helper()
	return deliveryStatusRequestReportedBy(t, domain, "postmaster@"+domain, domain, embedded)
}

// deliveryStatusRequestReportedBy wraps one exact embedded original in the
// shared synthetic report whose From and Reporting-MTA name the given
// reporting MTA, addressed to the original sender in domain.
func deliveryStatusRequestReportedBy(t *testing.T, domain, from, reportingMTA string, embedded []byte) DeliveryStatusRequest {
	t.Helper()
	outer := []byte("From: " + from + "\r\n" +
		"Content-Type: multipart/report; report-type=delivery-status; boundary=dsn\r\n\r\n" +
		"--dsn\r\nContent-Type: text/plain\r\n\r\nhuman\r\n" +
		"--dsn\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; " + reportingMTA + "\r\n\r\nFinal-Recipient: rfc822; recipient@" + domain + "\r\nAction: failed\r\nStatus: 5.1.1\r\n\r\n" +
		"--dsn\r\nContent-Type: message/rfc822\r\n\r\n" + string(embedded) + "\r\n--dsn--\r\n")
	request, err := NewPostfixDeliveryStatusRequest(
		outer,
		[]byte("<>"),
		[][]byte{[]byte("<sender@" + domain + ">")},
		signingServiceTestTenant,
	)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

// AllowSubdomainFrom selects the explicit downward-only Draft-09 Section
// 11.1 choice for signers built over this fixture key source, which
// publishes no Domain Policy Records.
func (p *deliveryStatusCancelingPublicKeys) AllowSubdomainFrom() bool { return false }
