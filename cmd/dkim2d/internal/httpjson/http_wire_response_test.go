package httpjson

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/croessner/dkim2"

	"github.com/croessner/dkim2/cmd/dkim2d/internal/httpjson/generated"
)

// TestProcessWireResponseEmitsRequiredEmptyVerifierCollections proves real
// unchanged PASS evidence remains a schema-valid JSON array representation.
func TestProcessWireResponseEmitsRequiredEmptyVerifierCollections(t *testing.T) {
	corpus := loadSelectedGoldenCorpus(t)
	result := authenticSelectedMatrixResult(t, corpus, selectedGoldenRSAKey(t, corpus), selectedMatrixCase{
		name: authenticationResultPass, vector: selectedRSAPassVector, outcome: selectedProviderFound,
		state: dkim2.ResultStatePASS, reason: dkim2.ReasonNone,
	})
	projection, err := mapVerifierProjection(result)
	if err != nil || projection == nil || len(projection.Hops) != 1 || projection.Hops[0].ChangeCount != 0 ||
		projection.Hops[0].AffectedHeaderCount != 0 {
		t.Fatal("authentic unchanged verifier projection did not map")
	}
	decision, err := dkim2.EvaluatePolicy(result)
	if err != nil {
		t.Fatalf("EvaluatePolicy() error = %v", err)
	}
	authentic, err := MapDomainResult(result, decision)
	if err != nil {
		t.Fatalf("MapDomainResult() error = %v", err)
	}
	_, authenticPolicy, ok := authentic.domainValues()
	if !ok {
		t.Fatal("authentic origin result did not expose policy values")
	}

	response := validWireProcessResponse()
	if response.Policy.Feedback.HistoryCoverage != authenticPolicy.Feedback.HistoryCoverage {
		t.Fatalf("wire fixture policy differs from authentic origin: fixture=%#v authentic=%#v", response.Policy, authenticPolicy)
	}
	response.VerifierProjection = projection
	wire, err := newJSONResponse(http.StatusOK, response, false, "", false)
	if err != nil {
		t.Fatalf("newJSONResponse() error = %v", err)
	}
	var decoded struct {
		VerifierProjection map[string]json.RawMessage `json:"verifier_projection"`
	}
	if err := json.Unmarshal(wire.body, &decoded); err != nil {
		t.Fatal("wire response did not contain verifier projection JSON")
	}
	hopsJSON, present := decoded.VerifierProjection["hops"]
	if !present {
		t.Fatal("wire response omitted required verifier hops")
	}
	var hops []map[string]json.RawMessage
	if err := json.Unmarshal(hopsJSON, &hops); err != nil || len(hops) != 1 || string(hopsJSON) == "null" {
		t.Fatal("wire response did not contain one verifier hop")
	}
	for field, want := range map[string]string{
		"signature_algorithms": `["rsa-sha256"]`,
		"change_classes":       "[]",
		"affected_headers":     "[]",
	} {
		value, present := hops[0][field]
		if !present || string(value) != want {
			t.Fatalf("required verifier collection %s = %s, want %s", field, value, want)
		}
	}
}

// TestPreMarshaledStatusResponseFreezesExactTagHeadAnd304Shapes covers representation metadata.
func TestPreMarshaledStatusResponseFreezesExactTagHeadAnd304Shapes(t *testing.T) {
	t.Parallel()
	value := generated.HealthResponse{
		ApiVersion: generated.V1,
		Draft:      generated.DraftIetfDkimDkim2Spec11,
		Status:     generated.Alive,
	}
	get, err := newStatusResponse(value, false, "Sat, 25 Jul 2026 08:00:00 GMT", true)
	if err != nil {
		t.Fatalf("newStatusResponse() error = %v", err)
	}
	sum := sha256.Sum256(get.body)
	wantTag := `"` + hex.EncodeToString(sum[:]) + `"`
	if get.etag != wantTag {
		t.Fatalf("ETag = %q, want %q", get.etag, wantTag)
	}

	getRecorder := httptest.NewRecorder()
	if err := get.write(getRecorder); err != nil {
		t.Fatalf("GET write() error = %v", err)
	}
	if getRecorder.Code != http.StatusOK || getRecorder.Body.String() != string(get.body) ||
		getRecorder.Header().Get("Content-Length") == "" || getRecorder.Header().Get("ETag") != wantTag {
		t.Fatal("GET response bytes or metadata differ")
	}

	head := get
	head.head = true
	headRecorder := httptest.NewRecorder()
	if err := head.write(headRecorder); err != nil {
		t.Fatalf("HEAD write() error = %v", err)
	}
	if headRecorder.Code != getRecorder.Code || headRecorder.Body.Len() != 0 ||
		headRecorder.Header().Get("Content-Length") != getRecorder.Header().Get("Content-Length") ||
		headRecorder.Header().Get("ETag") != wantTag {
		t.Fatal("HEAD response is not representation-identical")
	}

	notModifiedRecorder := httptest.NewRecorder()
	notModified, err := get.asNotModified()
	if err != nil {
		t.Fatalf("asNotModified() error = %v", err)
	}
	if err := notModified.write(notModifiedRecorder); err != nil {
		t.Fatalf("304 write() error = %v", err)
	}
	header := notModifiedRecorder.Header()
	if notModifiedRecorder.Code != http.StatusNotModified || notModifiedRecorder.Body.Len() != 0 ||
		header.Get("ETag") != wantTag || header.Get("Cache-Control") != testNoStoreValue ||
		header.Get("Connection") != testCloseValue || header.Get("Date") == "" {
		t.Fatal("304 required metadata differs")
	}
	for _, forbidden := range []string{
		"Content-Length", headerContentType, "X-Content-Type-Options", "Last-Modified",
		"Vary", "Allow", "Retry-After", "Accept-Ranges", "Content-Range",
	} {
		if _, present := header[forbidden]; present {
			t.Fatalf("304 emitted forbidden header %s", forbidden)
		}
	}
}

// TestPreMarshaledErrorResponseFreezesClosedBodyAndHeaders covers exact application errors.
func TestPreMarshaledErrorResponseFreezesClosedBodyAndHeaders(t *testing.T) {
	t.Parallel()
	response, err := newErrorResponse(
		http.StatusServiceUnavailable,
		generated.ErrorResponseCodeServiceOverloaded,
		generated.Availability,
		false,
		"",
		false,
	)
	if err != nil {
		t.Fatalf("newErrorResponse() error = %v", err)
	}
	recorder := httptest.NewRecorder()
	if err := response.write(recorder); err != nil {
		t.Fatalf("write() error = %v", err)
	}
	if recorder.Code != http.StatusServiceUnavailable ||
		recorder.Header().Get("Retry-After") != "1" ||
		recorder.Header().Get("Connection") != testCloseValue ||
		recorder.Header().Get("Cache-Control") != testNoStoreValue ||
		recorder.Header().Get("X-Content-Type-Options") != testNoSniffValue ||
		recorder.Header().Get("Content-Length") == "" ||
		recorder.Header().Get("Date") != "" {
		t.Fatal("503 response headers differ")
	}
	const want = `{"api_version":"v1","category":"availability","code":"service_overloaded","draft":"draft-ietf-dkim-dkim2-spec-11"}`
	if recorder.Body.String() != want {
		t.Fatalf("503 body = %q, want %q", recorder.Body.String(), want)
	}
}

// TestApplyResponseDateFreezesValidatedStatusPolicy proves Date cannot fall back to Go's wall clock.
func TestApplyResponseDateFreezesValidatedStatusPolicy(t *testing.T) {
	t.Parallel()
	const date = "Thu, 01 Jan 1970 00:00:00 GMT"
	for _, testCase := range []struct {
		name    string
		status  int
		present bool
		want    string
	}{
		{name: "204 provider", status: http.StatusNoContent, present: true, want: date},
		{name: "304 provider", status: http.StatusNotModified, present: true, want: date},
		{name: "414 provider", status: http.StatusRequestURITooLong, present: true, want: date},
		{name: "501 provider", status: http.StatusNotImplemented, present: true},
		{name: "505 provider", status: http.StatusHTTPVersionNotSupported, present: true},
		{name: "204 unavailable", status: http.StatusNoContent},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			header := make(http.Header)
			header.Set("Date", "Go-wall-clock-placeholder")
			applyResponseDate(header, testCase.status, date, testCase.present)
			if got := header.Get("Date"); got != testCase.want {
				t.Fatalf("Date = %q, want %q", got, testCase.want)
			}
			if testCase.want == "" {
				if value, present := header["Date"]; !present || value != nil {
					t.Fatal("Date omission did not suppress Go's automatic field")
				}
			}
		})
	}
}

// TestPreMarshaledResponseRejectsForgedStatusCodeCategoryCrossProducts freezes the matrix.
func TestPreMarshaledResponseRejectsForgedStatusCodeCategoryCrossProducts(t *testing.T) {
	t.Parallel()
	for _, testCase := range []struct {
		status   int
		code     generated.ErrorResponseCode
		category generated.ErrorResponseCategory
	}{
		{status: http.StatusBadRequest, code: generated.ErrorResponseCodeInternalError, category: generated.Internal},
		{status: http.StatusInternalServerError, code: generated.ErrorResponseCodeInvalidJson, category: generated.Request},
		{status: http.StatusServiceUnavailable, code: generated.ErrorResponseCodeServiceNotReady, category: generated.Request},
		{status: http.StatusForbidden, code: generated.ErrorResponseCodeForbidden, category: generated.Availability},
		{status: http.StatusOK, code: generated.ErrorResponseCodeForbidden, category: generated.Request},
	} {
		if _, err := newErrorResponse(testCase.status, testCase.code, testCase.category, false, "", false); err == nil {
			t.Fatalf("forged matrix row %#v was accepted", testCase)
		}
	}
	if _, err := newJSONResponse(http.StatusCreated, generated.ProcessResponse{}, false, "", false); err == nil {
		t.Fatal("arbitrary JSON success status was accepted")
	}
	if _, err := newJSONResponse(http.StatusOK, generated.ProcessResponse{}, false, "", false); err == nil {
		t.Fatal("forged empty process DTO was accepted")
	}
	if _, err := newStatusResponse(generated.HealthResponse{
		ApiVersion: generated.V1,
		Draft:      generated.DraftIetfDkimDkim2Spec11,
		Status:     "forged",
	}, false, "", false); err == nil {
		t.Fatal("forged status DTO was accepted")
	}
	if _, err := newStatusResponse(struct{}{}, false, "", false); err == nil {
		t.Fatal("parallel status DTO was accepted")
	}
}

// TestProcessWireValidationRejectsSkippedReplayAfterPass proves the final
// response boundary preserves the exact replay coordinator matrix: a skipped
// replay beside PASS/accept is incoherent, while a direct i=1-only delivery
// reports its own not_eligible class (Draft-09 Section 15.1).
func TestProcessWireValidationRejectsSkippedReplayAfterPass(t *testing.T) {
	response := validWireProcessResponse()
	if !validProcessResponse(response) {
		t.Fatal("valid disabled-replay response was rejected")
	}
	response.Replay.Class = generated.NotChecked
	if validProcessResponse(response) {
		t.Fatal("PASS plus accept with skipped replay was accepted")
	}
	response.Replay.Class = generated.NotEligible
	if !validProcessResponse(response) {
		t.Fatal("PASS plus accept for a direct delivery was rejected")
	}
	response.Disposition = generated.DispositionReject
	if validProcessResponse(response) {
		t.Fatal("direct delivery with a disposition beside the policy verdict was accepted")
	}
	response = validWireProcessResponse()
	response.Actions = generated.ActionPlan{{
		Type: generated.AddHeader, Name: generated.AuthenticationResults,
		Value: testInboundPassReport,
	}}
	if !validProcessResponse(response) {
		t.Fatal("daemon-owned process report was rejected")
	}
	response.Actions[0].Value = "mx.example.test; dkim2=fail"
	if validProcessResponse(response) {
		t.Fatal("process report inconsistent with verification was accepted")
	}
	response = validWireProcessResponse()
	response.Actions = generated.ActionPlan{{
		Type: generated.AddHeader, Name: generated.AuthenticationResults,
		Value: testInboundPassReport,
	}}
	response.Disposition = generated.DispositionContinue
	response.Policy.Mode = generated.Testing
	response.Policy.PrimaryReason = generated.TestingModeObserve
	response.Policy.Verdict = generated.PolicyResultVerdictContinue
	response.Replay.Class = generated.NotChecked
	if !validProcessResponse(response) {
		t.Fatal("testing continue report was rejected")
	}
	response.Disposition = generated.DispositionReject
	response.Policy.Verdict = generated.PolicyResultVerdictReject
	if validProcessResponse(response) {
		t.Fatal("rejecting process response carried a report action")
	}
}

// validWireProcessResponse returns one complete PASS-plus-accept response.
func validWireProcessResponse() generated.ProcessResponse {
	return generated.ProcessResponse{
		Actions:    generated.ActionPlan{},
		ApiVersion: generated.V1,
		Authentication: generated.AuthenticationResult{
			PrimaryReason: generated.AuthenticationResultPrimaryReasonNone,
			State:         generated.PASS,
		},
		Disposition: generated.DispositionAccept,
		Draft:       generated.DraftIetfDkimDkim2Spec11,
		Verification: generated.VerificationResult{
			Checks: []generated.VerificationCheck{{
				Class:  generated.VerificationCheckClassProtocol,
				Reason: generated.VerificationReasonNone,
			}},
			CustodyStructure:     generated.VerificationResultCustodyStructureNotPresent,
			HistoricalContent:    generated.VerificationResultHistoricalContentComplete,
			HistoricalSignatures: generated.VerificationResultHistoricalSignaturesComplete,
			PrimaryReason:        generated.VerificationReasonNone,
			Scope:                generated.Chain,
			SignatureSets:        []generated.SignatureSetResult{},
			State:                generated.PASS,
			Target:               &generated.VerificationTarget{Sequence: "1", Instance: "1"},
		},
		VerifierProjection: &generated.VerifierProjection{
			Schema: generated.Dkim2VerifierProjectionV1, Draft: generated.DraftIetfDkimDkim2Spec11,
			BindingAlgorithm: generated.Sha256, Binding: make([]byte, 32),
			Hops: []generated.VerifierHop{{
				Sequence: "1", MessageInstance: "1", HopBinding: make([]byte, 32), SignerDomain: testExampleDomain,
				SignatureAlgorithms: []generated.VerifierHopSignatureAlgorithms{generated.VerifierAlgorithmRSASHA256},
				SignatureState:      generated.VerifierHopSignatureStatePass, CustodyTransition: generated.VerifierHopCustodyTransitionOrigin,
				RecipeMode: generated.Unchanged, RecipeBodyMode: generated.VerifierHopRecipeBodyModeAbsent,
				RecipeDigest: make([]byte, 32), AffectedHeaders: []string{}, ChangeClasses: []generated.VerifierHopChangeClasses{},
				HistoryHeaderState: generated.VerifierHistoryStateMatched, HistoryBodyState: generated.VerifierHistoryStateMatched,
				BodyAvailability: generated.VerifierHopBodyAvailabilityKnown,
			}},
		},
		Policy: generated.PolicyResult{
			Feedback: generated.PolicyFeedback{
				HistoryCoverage: generated.PolicyFeedbackHistoryCoverageComplete,
			},
			Findings: []generated.PolicyFinding{{
				Reason: generated.ProtocolPass, Severity: generated.Info,
			}},
			Mode:          generated.Strict,
			PrimaryReason: generated.ProtocolPass,
			Verdict:       generated.PolicyResultVerdictAccept,
		},
		Replay: generated.ReplayResult{Class: generated.Disabled},
	}
}

// TestPreMarshaledResponseBuildersRejectForgedMetadata proves private-type invariants.
func TestPreMarshaledResponseBuildersRejectForgedMetadata(t *testing.T) {
	t.Parallel()
	health := generated.HealthResponse{
		ApiVersion: generated.V1,
		Draft:      generated.DraftIetfDkimDkim2Spec11,
		Status:     generated.Alive,
	}
	if _, err := newStatusResponse(health, false, "forged\r\nX-Leak: value", true); err == nil {
		t.Fatal("forged Date was accepted")
	}
	if _, err := newStatusResponse(health, false, "Fri, 25 Jul 2026 08:00:00 GMT", true); err == nil {
		t.Fatal("wrong-weekday Date was accepted")
	}
	if _, err := newStatusResponse(health, false, "Sat, 25 Jul 2026 08:00:00 UTC", true); err == nil {
		t.Fatal("noncanonical Date was accepted")
	}
	selected, err := newStatusResponse(health, false, "", false)
	if err != nil {
		t.Fatalf("newStatusResponse() error = %v", err)
	}
	if _, err := (preMarshaledResponse{}).asNotModified(); err == nil {
		t.Fatal("forged 304 source was accepted")
	}
	selectedHead := selected
	selectedHead.head = true
	if _, err := selectedHead.asNotModified(); err != nil {
		t.Fatalf("HEAD selected representation could not derive 304: %v", err)
	}
	if _, err := selected.withAllow("GET\r\nX-Leak: value"); err == nil {
		t.Fatal("header-unsafe Allow was accepted")
	}
	methodNotAllowed, err := newErrorResponse(
		http.StatusMethodNotAllowed,
		generated.ErrorResponseCodeMethodNotAllowed,
		generated.Request,
		false,
		"",
		false,
	)
	if err != nil {
		t.Fatalf("newErrorResponse() error = %v", err)
	}
	for _, value := range []string{"GET, HEAD", http.MethodPost} {
		if _, err := methodNotAllowed.withAllow(value); err != nil {
			t.Fatalf("withAllow(%q) error = %v", value, err)
		}
	}
	if _, err := selected.withAllow("GET, HEAD"); err == nil {
		t.Fatal("Allow was attached to a non-405 response")
	}
}

// TestLocalPassPolicyCoherence rejects a local-only reason hidden inside full verification.
func TestLocalPassPolicyCoherence(t *testing.T) {
	value := validWireProcessResponse()
	value.Policy.PrimaryReason = generated.ProtocolLocalpass
	if validProcessResponse(value) {
		t.Error("PASS accepted a LOCALPASS primary reason")
	}
	value = validWireProcessResponse()
	value.Policy.Findings = append(value.Policy.Findings, generated.PolicyFinding{Reason: generated.ProtocolLocalpass, Severity: generated.Info})
	if validProcessResponse(value) {
		t.Error("PASS accepted a hidden LOCALPASS finding")
	}
	value = validWireProcessResponse()
	value.Verification.State = generated.LOCALPASS
	value.Authentication.State = generated.LOCALPASS
	value.Verification.HistoricalContent = generated.VerificationResultHistoricalContentPartial
	value.VerifierProjection = nil
	value.Actions = nil
	value.Replay.Class = generated.NotChecked
	value.Policy.PrimaryReason = generated.ProtocolLocalpass
	value.Policy.Findings[0].Reason = generated.ProtocolLocalpass
	if !validProcessResponse(value) {
		t.Error("coherent LOCALPASS rejected")
	}
	value.Policy.Mode = generated.Testing
	value.Policy.PrimaryReason = generated.TestingModeObserve
	value.Policy.Verdict = generated.PolicyResultVerdictContinue
	value.Disposition = generated.DispositionContinue
	value.Policy.Findings = append(value.Policy.Findings, generated.PolicyFinding{Reason: generated.TestingModeObserve, Severity: generated.Warning})
	if !validProcessResponse(value) {
		t.Error("testing LOCALPASS rejected")
	}
	value.Policy.Findings[0].Reason = generated.ProtocolPass
	if validProcessResponse(value) {
		t.Error("testing concealed a contradictory PASS finding")
	}
}
