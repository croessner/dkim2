package httpjson

import (
	"context"
	"encoding/base64"
	"net/http"
)

const (
	localCapabilityHeader             = "X-DKIM2-Capability"
	dsnSignCapabilityHeader           = "X-DKIM2-DSN-Sign-Capability"
	switchPostDSNSignCapabilityHeader = "X-DKIM2-SwitchPost-DSN-Sign-Capability"
	batchReviseCapabilityHeader       = "X-DKIM2-Batch-Revise-Capability"
	// dsnPropagateCapabilityHeader carries the credential of the propagation
	// and propagation-commit routes only. It is distinct from every other
	// route credential in both directions.
	dsnPropagateCapabilityHeader = "X-DKIM2-DSN-Propagate-Capability"
)

type localCapabilityMarker struct{}

// capabilityMatcher is the comparison-only protected capability boundary.
type capabilityMatcher interface {
	Equal([]byte) bool
}

// authenticateLocalCapability validates and removes the local process capability.
func authenticateLocalCapability(
	request *http.Request,
	matcher capabilityMatcher,
) (*http.Request, bool) {
	return authenticateCapability(request, localCapabilityHeader, matcher)
}

// authenticateCapability validates and removes one operation-specific local capability.
func authenticateCapability(
	request *http.Request,
	header string,
	matcher capabilityMatcher,
) (*http.Request, bool) {
	if request == nil {
		return request, false
	}
	values := request.Header.Values(header)
	// A SwitchPost attestation must never accompany another authority.
	mixed := hasHeader(request.Header, switchPostDSNSignCapabilityHeader) && (hasHeader(request.Header, dsnSignCapabilityHeader) || hasHeader(request.Header, localCapabilityHeader) || hasHeader(request.Header, batchReviseCapabilityHeader) || hasHeader(request.Header, dsnPropagateCapabilityHeader))
	request.Header.Del(localCapabilityHeader)
	request.Header.Del(dsnSignCapabilityHeader)
	request.Header.Del(switchPostDSNSignCapabilityHeader)
	request.Header.Del(dsnPropagateCapabilityHeader)
	request.Header.Del(batchReviseCapabilityHeader)
	if mixed || nilInterfaceValue(matcher) || len(values) != 1 || len(values[0]) != 43 {
		return request, false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(values[0])
	defer clear(decoded)
	if err != nil || len(decoded) != 32 ||
		base64.RawURLEncoding.EncodeToString(decoded) != values[0] ||
		!matcher.Equal(decoded) {
		return request, false
	}
	return request.WithContext(context.WithValue(request.Context(), localCapabilityMarker{}, true)), true
}

// localCapabilityAuthenticated reports only the private preflight marker.
func localCapabilityAuthenticated(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	authenticated, ok := ctx.Value(localCapabilityMarker{}).(bool)
	return ok && authenticated
}
