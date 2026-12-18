package authresults

import (
	"strings"

	"github.com/croessner/dkim2"
)

const (
	localReason   = string(dkim2.PolicyReasonProtocolLocalPass)
	testingReason = string(dkim2.PolicyReasonTestingModeObserve)
)

// LocalPassConsistent checks the draft-11 transport-only result across generated
// response types. The caller validates the closed enums, coverage and replay.
// Testing changes the policy decision but preserves the base protocol finding.
func LocalPassConsistent(verification, authentication, mode, verdict, primary string, reasonless bool,
	count int, finding func(int) (reason, severity string, sequenced bool)) bool {
	const local = string(dkim2.ResultStateLOCALPASS)

	if count < 1 || count > 128 || finding == nil {
		return false
	}
	if verification != local && authentication != local {
		if primary == localReason {
			return false
		}
		for i := range count {
			reason, _, _ := finding(i)
			if reason == localReason {
				return false
			}
		}
		return true
	}
	if verification != local || authentication != local || !reasonless {
		return false
	}
	testing := mode == "testing"
	if testing {
		if primary != testingReason || verdict != "continue" || count < 2 {
			return false
		}
	} else if (mode != "strict" && mode != "permissive") || primary != localReason || verdict != "accept" {
		return false
	}
	return localFindingsConsistent(testing, count, finding)
}

// localFindingsConsistent checks the evaluator's base finding order before hop evidence.
func localFindingsConsistent(testing bool, count int, finding func(int) (string, string, bool)) bool {
	for i := range count {
		reason, severity, sequenced := finding(i)
		switch {
		case i == 0:
			if reason != localReason || severity != "info" || sequenced {
				return false
			}
		case testing && i == 1:
			if reason != testingReason || severity != "warning" || sequenced {
				return false
			}
		default:
			if strings.HasPrefix(reason, "protocol_") || reason == testingReason || reason == "permissive_override" {
				return false
			}
		}
	}
	return true
}
