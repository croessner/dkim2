package app

import (
	"testing"

	"github.com/croessner/dkim2"
)

// TestLocalPassTelemetry distinguishes local acceptance from complete verification.
func TestLocalPassTelemetry(t *testing.T) {
	for _, tc := range []struct {
		state                   dkim2.ResultState
		result, verdict, reason string
	}{
		{dkim2.ResultStateLOCALPASS, "partial", "localpass", "policy"},
		{dkim2.ResultStatePASS, "success", "pass", "none"},
	} {
		result, verdict := verificationObservationState(tc.state)
		reason := policyReasonClass(tc.state)
		if result != tc.result || verdict != tc.verdict || reason != tc.reason {
			t.Errorf("%s emitted %s/%s/%s", tc.state, result, verdict, reason)
		}
	}
}
