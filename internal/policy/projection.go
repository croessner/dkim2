package policy

import (
	"slices"

	"github.com/croessner/dkim2/internal/combine"
)

const hardMaxSignatureFacts = 16

// VerificationReason identifies the authoritative aggregate verification reason.
type VerificationReason string

// Closed verification reason constants mirrored from service verification outcomes.
const (
	VerificationReasonNone                    VerificationReason = "none"
	VerificationReasonLimitExceeded           VerificationReason = "limit_exceeded"
	VerificationReasonMalformedMessage        VerificationReason = "malformed_message"
	VerificationReasonMalformedProtocol       VerificationReason = "malformed_protocol"
	VerificationReasonDuplicateHashAlgorithm  VerificationReason = "duplicate_hash_algorithm"
	VerificationReasonInvalidRecipeJSON       VerificationReason = "invalid_recipe_json"
	VerificationReasonInvalidRecipe           VerificationReason = "invalid_recipe"
	VerificationReasonFromNotAuthentic        VerificationReason = "from_not_authentic"
	VerificationReasonFromSubdomainForbidden  VerificationReason = "from_subdomain_forbidden"
	VerificationReasonDomainPolicyTemporary   VerificationReason = "domain_policy_temporary"
	VerificationReasonDomainPolicyAmbiguous   VerificationReason = "domain_policy_ambiguous"
	VerificationReasonDomainPolicyInvalid     VerificationReason = "domain_policy_invalid"
	VerificationReasonDuplicateSelector       VerificationReason = "duplicate_selector"
	VerificationReasonMissingProtocol         VerificationReason = "missing_protocol"
	VerificationReasonSequenceInvalid         VerificationReason = "sequence_invalid"
	VerificationReasonUnsupportedAlgorithm    VerificationReason = "unsupported_algorithm"
	VerificationReasonHashMismatch            VerificationReason = "hash_mismatch"
	VerificationReasonSignatureMismatch       VerificationReason = "signature_mismatch"
	VerificationReasonMissingKey              VerificationReason = "missing_key"
	VerificationReasonInvalidKey              VerificationReason = "invalid_key"
	VerificationReasonAmbiguousKey            VerificationReason = "ambiguous_key"
	VerificationReasonRevokedKey              VerificationReason = "revoked_key"
	VerificationReasonUnsupportedKeyType      VerificationReason = "unsupported_key_type"
	VerificationReasonKeyAlgorithmMismatch    VerificationReason = "key_algorithm_mismatch"
	VerificationReasonProviderTemporary       VerificationReason = "provider_temporary"
	VerificationReasonProviderPermanent       VerificationReason = "provider_permanent"
	VerificationReasonProviderContract        VerificationReason = "provider_contract"
	VerificationReasonTimestampInvalid        VerificationReason = "timestamp_invalid"
	VerificationReasonEnvelopeMismatch        VerificationReason = "envelope_mismatch"
	VerificationReasonDomainAlignmentMismatch VerificationReason = "domain_alignment_mismatch"
	VerificationReasonNextDomainMismatch      VerificationReason = "next_domain_mismatch"
	VerificationReasonCustodyMismatch         VerificationReason = "custody_mismatch"
	VerificationReasonOutOfBandRequired       VerificationReason = "out_of_band_required"
	VerificationReasonBodyHistoryUnavailable  VerificationReason = "body_history_unavailable"
	VerificationReasonInternalContract        VerificationReason = "internal_contract"
)

// Known reports whether reason belongs to the closed verification vocabulary.
func (r VerificationReason) Known() bool {
	switch r {
	case VerificationReasonNone, VerificationReasonLimitExceeded, VerificationReasonMalformedMessage,
		VerificationReasonMalformedProtocol, VerificationReasonDuplicateHashAlgorithm, VerificationReasonInvalidRecipeJSON,
		VerificationReasonInvalidRecipe, VerificationReasonFromNotAuthentic, VerificationReasonFromSubdomainForbidden,
		VerificationReasonDomainPolicyTemporary, VerificationReasonDomainPolicyAmbiguous, VerificationReasonDomainPolicyInvalid,
		VerificationReasonDuplicateSelector, VerificationReasonMissingProtocol, VerificationReasonSequenceInvalid,
		VerificationReasonUnsupportedAlgorithm, VerificationReasonHashMismatch, VerificationReasonSignatureMismatch,
		VerificationReasonMissingKey, VerificationReasonInvalidKey, VerificationReasonAmbiguousKey,
		VerificationReasonRevokedKey, VerificationReasonUnsupportedKeyType, VerificationReasonKeyAlgorithmMismatch,
		VerificationReasonProviderTemporary, VerificationReasonProviderPermanent, VerificationReasonProviderContract,
		VerificationReasonTimestampInvalid, VerificationReasonEnvelopeMismatch, VerificationReasonDomainAlignmentMismatch,
		VerificationReasonNextDomainMismatch, VerificationReasonCustodyMismatch, VerificationReasonOutOfBandRequired,
		VerificationReasonBodyHistoryUnavailable, VerificationReasonInternalContract:
		return true
	default:
		return false
	}
}

// ProtocolForVerificationReason is the single owner of the Draft-09 Section
// 14.1 state of every verification reason. PASS carries only none. FAIL means
// verification completed and the message is not a Fully Verified DKIM2
// Message: hash and signature mismatches (Sections 14.6 and 14.7), timestamp
// failures (14.3), Chain of Custody failures including the envelope, MAIL
// FROM and d= alignment, next-domain, custody adjacency, and unmet
// out-of-band arrangements (14.4 and 13.2), an inauthentic From, and a From
// whose strict Domain Policy Record forbids subdomain signing (14.8 and 3.8).
// TEMPERROR is a temporary inability to retrieve a DNS record (14.1): a
// temporary key-provider failure or an unavailable Domain Policy Record
// (3.8). Every other reason, including malformed, missing, duplicate,
// sequence, algorithm, key, Recipe, limit, and internal failures (14.2 and
// 14.5), multiple Domain Policy Records (3.8), and an invalid Domain Policy
// Record (local interpretation D1), is PERMERROR; a history whose body cannot
// be checked below a null Recipe is the Section 14.2 "has a null recipe"
// PERMERROR.
func ProtocolForVerificationReason(reason VerificationReason) (ProtocolClass, bool) {
	switch reason {
	case VerificationReasonNone:
		return ProtocolPASS, true
	case VerificationReasonHashMismatch, VerificationReasonSignatureMismatch,
		VerificationReasonTimestampInvalid, VerificationReasonEnvelopeMismatch,
		VerificationReasonDomainAlignmentMismatch, VerificationReasonNextDomainMismatch,
		VerificationReasonCustodyMismatch, VerificationReasonOutOfBandRequired,
		VerificationReasonFromNotAuthentic, VerificationReasonFromSubdomainForbidden:
		return ProtocolFAIL, true
	case VerificationReasonProviderTemporary, VerificationReasonDomainPolicyTemporary:
		return ProtocolTEMPERROR, true
	default:
		if !reason.Known() {
			return "", false
		}
		return ProtocolPERMERROR, true
	}
}

// HistoryCoverage identifies the authenticated history represented by a projection.
type HistoryCoverage string

const (
	// HistoryNotEvaluated records the current verifier's deliberately unevaluated history.
	HistoryNotEvaluated HistoryCoverage = "not_evaluated"
	// HistoryComplete records exact contiguous authenticated coverage through the target.
	HistoryComplete HistoryCoverage = "complete"
	// HistoryIndeterminate records explicitly partial authenticated coverage.
	HistoryIndeterminate HistoryCoverage = "indeterminate"
)

// Known reports whether coverage belongs to the closed vocabulary.
func (h HistoryCoverage) Known() bool {
	return h == HistoryNotEvaluated || h == HistoryComplete || h == HistoryIndeterminate
}

// PreTargetReason identifies why no authoritative target was available.
type PreTargetReason string

const (
	// PreTargetLimitExceeded reports a pre-target resource limit.
	PreTargetLimitExceeded PreTargetReason = "limit_exceeded"
	// PreTargetMalformedMessage reports malformed RFC 5322 input.
	PreTargetMalformedMessage PreTargetReason = "malformed_message"
	// PreTargetMalformedProtocol reports malformed DKIM2 input.
	PreTargetMalformedProtocol PreTargetReason = "malformed_protocol"
	// PreTargetDuplicateHashAlgorithm reports a repeated h= algorithm before target selection.
	PreTargetDuplicateHashAlgorithm PreTargetReason = "duplicate_hash_algorithm"
	// PreTargetDuplicateSelector reports a repeated selector before target selection.
	PreTargetDuplicateSelector PreTargetReason = "duplicate_selector"
	// PreTargetMissingProtocol reports absent required DKIM2 state.
	PreTargetMissingProtocol PreTargetReason = "missing_protocol"
	// PreTargetSequenceInvalid reports invalid DKIM2 sequencing.
	PreTargetSequenceInvalid PreTargetReason = "sequence_invalid"
	// PreTargetInternalContract reports an impossible internal state.
	PreTargetInternalContract PreTargetReason = "internal_contract"
)

// Known reports whether reason belongs to the closed pre-target vocabulary.
func (r PreTargetReason) Known() bool {
	switch r {
	case PreTargetLimitExceeded, PreTargetMalformedMessage, PreTargetMalformedProtocol, PreTargetDuplicateHashAlgorithm,
		PreTargetDuplicateSelector,
		PreTargetMissingProtocol, PreTargetSequenceInvalid, PreTargetInternalContract:
		return true
	default:
		return false
	}
}

// SetAlgorithm identifies a bounded signature algorithm family.
type SetAlgorithm string

const (
	// SetAlgorithmRSA identifies RSA-SHA256.
	SetAlgorithmRSA SetAlgorithm = "rsa-sha256"
	// SetAlgorithmEd25519 identifies Ed25519-SHA256.
	SetAlgorithmEd25519 SetAlgorithm = "ed25519-sha256"
	// SetAlgorithmNISTP384SHA384 identifies P-384 signature facts.
	SetAlgorithmNISTP384SHA384 SetAlgorithm = "nistp384-sha384"
	// SetAlgorithmMLDSA44 identifies pure ML-DSA-44.
	SetAlgorithmMLDSA44 SetAlgorithm = "mldsa44"
	// SetAlgorithmUnknown identifies an unknown algorithm.
	SetAlgorithmUnknown SetAlgorithm = "unknown"
)

// Known reports whether algorithm belongs to the closed vocabulary.
func (a SetAlgorithm) Known() bool {
	return a == SetAlgorithmRSA || a == SetAlgorithmEd25519 || a == SetAlgorithmNISTP384SHA384 || a == SetAlgorithmMLDSA44 || a == SetAlgorithmUnknown
}

// SetStatus identifies one sealed signature-set outcome.
type SetStatus string

const (
	// SetStatusPass reports a supported signature pass.
	SetStatusPass SetStatus = "pass"
	// SetStatusFail reports a supported signature mismatch.
	SetStatusFail SetStatus = "fail"
	// SetStatusPermerror reports a permanent set failure.
	SetStatusPermerror SetStatus = "permerror"
	// SetStatusTemperror reports a temporary provider failure.
	SetStatusTemperror SetStatus = "temperror"
)

// Known reports whether status belongs to the closed vocabulary.
func (s SetStatus) Known() bool {
	return s == SetStatusPass || s == SetStatusFail || s == SetStatusPermerror || s == SetStatusTemperror
}

// SetReason identifies a bounded signature-set reason.
type SetReason string

// Closed signature-set reason constants retained by the policy projection.
const (
	SetReasonNone                 SetReason = "none"
	SetReasonSignatureMismatch    SetReason = "signature_mismatch"
	SetReasonUnsupportedAlgorithm SetReason = "unsupported_algorithm"
	SetReasonMissingKey           SetReason = "missing_key"
	SetReasonInvalidKey           SetReason = "invalid_key"
	SetReasonAmbiguousKey         SetReason = "ambiguous_key"
	SetReasonRevokedKey           SetReason = "revoked_key"
	SetReasonUnsupportedKeyType   SetReason = "unsupported_key_type"
	SetReasonKeyAlgorithmMismatch SetReason = "key_algorithm_mismatch"
	SetReasonProviderTemporary    SetReason = "provider_temporary"
	SetReasonProviderPermanent    SetReason = "provider_permanent"
	SetReasonProviderContract     SetReason = "provider_contract"
	SetReasonInternalContract     SetReason = "internal_contract"
)

// Known reports whether reason belongs to the closed signature-set vocabulary.
func (r SetReason) Known() bool {
	switch r {
	case SetReasonNone, SetReasonSignatureMismatch, SetReasonUnsupportedAlgorithm,
		SetReasonMissingKey, SetReasonInvalidKey, SetReasonAmbiguousKey, SetReasonRevokedKey,
		SetReasonUnsupportedKeyType, SetReasonKeyAlgorithmMismatch, SetReasonProviderTemporary,
		SetReasonProviderPermanent, SetReasonProviderContract, SetReasonInternalContract:
		return true
	default:
		return false
	}
}

// SignatureFact stores bounded pre-retention signature-set outcome facts.
type SignatureFact struct {
	algorithm SetAlgorithm
	status    SetStatus
	reason    SetReason
}

// NewSignatureFact constructs one coherent sealed signature-set fact.
func NewSignatureFact(algorithm SetAlgorithm, status SetStatus, reason SetReason) (SignatureFact, error) {
	fact := SignatureFact{algorithm: algorithm, status: status, reason: reason}
	if !fact.Valid() {
		return SignatureFact{}, newError(ErrorInternalContract)
	}
	return fact, nil
}

// Valid reports whether the fact has coherent closed dimensions.
func (f SignatureFact) Valid() bool {
	if !f.algorithm.Known() || !f.status.Known() || !f.reason.Known() {
		return false
	}
	switch f.status {
	case SetStatusPass:
		return f.reason == SetReasonNone && f.algorithm != SetAlgorithmUnknown
	case SetStatusFail:
		return f.reason == SetReasonSignatureMismatch && f.algorithm != SetAlgorithmUnknown
	case SetStatusTemperror:
		return f.reason == SetReasonProviderTemporary && f.algorithm != SetAlgorithmUnknown
	case SetStatusPermerror:
		// Draft-09 Section 14.6 step 4: unsupported_algorithm is the
		// PERMERROR of an unknown or locally disabled algorithm; an unknown
		// algorithm has no key, so it admits no other set reason.
		return f.reason != SetReasonNone && f.reason != SetReasonSignatureMismatch && f.reason != SetReasonProviderTemporary &&
			(f.algorithm != SetAlgorithmUnknown || f.reason == SetReasonUnsupportedAlgorithm || f.reason == SetReasonInternalContract)
	default:
		return false
	}
}

// Algorithm returns the bounded algorithm family.
func (f SignatureFact) Algorithm() SetAlgorithm { return f.algorithm }

// Status returns the bounded set outcome.
func (f SignatureFact) Status() SetStatus { return f.status }

// Reason returns the bounded set reason.
func (f SignatureFact) Reason() SetReason { return f.reason }

// HopFact stores one authenticated flag and transition fact.
type HopFact struct {
	sequence   uint64
	transition TransitionState
	feedback   bool
	feedHere   bool
	exploded   bool
}

// NewAuthenticatedHopFact constructs one authenticated fact for service-owned minting.
func NewAuthenticatedHopFact(sequence uint64, transition TransitionState, feedback, feedHere, exploded bool) (HopFact, error) {
	fact := HopFact{sequence: sequence, transition: transition, feedback: feedback, feedHere: feedHere, exploded: exploded}
	if !fact.Valid() {
		return HopFact{}, newError(ErrorInternalContract)
	}
	return fact, nil
}

// Valid reports whether the authenticated fact is structurally bounded.
func (h HopFact) Valid() bool { return h.sequence > 0 && h.transition.Known() }

// Sequence returns the authenticated signature sequence.
func (h HopFact) Sequence() uint64 { return h.sequence }

// Transition returns the authenticated transition state.
func (h HopFact) Transition() TransitionState { return h.transition }

// Feedback reports the authenticated feedback request.
func (h HopFact) Feedback() bool { return h.feedback }

// FeedHere reports the authenticated relay preference.
func (h HopFact) FeedHere() bool { return h.feedHere }

// Exploded reports the authenticated exploded marker.
func (h HopFact) Exploded() bool { return h.exploded }

// Projection is an immutable authenticated policy input sealed by verification service code.
type Projection struct {
	form               TargetForm
	protocol           ProtocolClass
	verificationReason VerificationReason
	targetSequence     uint64
	preTarget          PreTargetReason
	history            HistoryCoverage
	hops               []HopFact
	signatureFacts     []SignatureFact
	signatureLayout    combine.Layout
	revisionFailure    bool
	chainFailure       bool
	receivedDSN        ReceivedDSNFacts
	hasReceivedDSN     bool
	// hashUnsupported records a PERMERROR Section 14.7 target hash
	// combination, sealed only through NewGroupedSelectedTargetProjection.
	hashUnsupported bool
}

// NewSelectedProjection seals a selected target with aggregate reason
// provenance whose signature facts form one sig-all group, the layout of an
// s= value without "|".
func NewSelectedProjection(protocol ProtocolClass, reason VerificationReason, target uint64, hops []HopFact, signatures []SignatureFact, limits Limits) (Projection, error) {
	layout, _ := combine.SingleGroup(len(signatures))
	return NewGroupedSelectedProjection(protocol, reason, target, hops, signatures, layout, limits)
}

// NewGroupedSelectedProjection seals a selected target whose signature facts
// are in field order under the parsed Draft-09 sig-any/sig-all layout. The
// layout lets validation recompute the Section 14.6 combination exactly. The
// target hash combination is recorded as checkable, so an
// unsupported_algorithm reason must come from the decisive set.
func NewGroupedSelectedProjection(protocol ProtocolClass, reason VerificationReason, target uint64, hops []HopFact, signatures []SignatureFact, layout combine.Layout, limits Limits) (Projection, error) {
	return NewGroupedSelectedTargetProjection(protocol, reason, target, hops, signatures, layout, TargetHashCheckable, limits)
}

// TargetHash is the sealed class of the selected target's Draft-09 Section
// 14.7 hash combination as far as the aggregate reason depends on it.
type TargetHash string

const (
	// TargetHashCheckable reports a hash combination that is PASS or FAIL.
	TargetHashCheckable TargetHash = "checkable"
	// TargetHashUnsupported reports a PERMERROR hash combination: no
	// hash-all group of implemented algorithms decided it.
	TargetHashUnsupported TargetHash = "unsupported"
)

// Known reports whether h belongs to the closed vocabulary.
func (h TargetHash) Known() bool { return h == TargetHashCheckable || h == TargetHashUnsupported }

// NewGroupedSelectedTargetProjection seals a selected target like
// NewGroupedSelectedProjection and additionally records the target hash
// class, the only non-set source of a PERMERROR unsupported_algorithm.
func NewGroupedSelectedTargetProjection(protocol ProtocolClass, reason VerificationReason, target uint64, hops []HopFact, signatures []SignatureFact, layout combine.Layout, hash TargetHash, limits Limits) (Projection, error) {
	if !hash.Known() {
		return Projection{}, newError(ErrorInternalContract)
	}
	projection := Projection{form: TargetSelected, protocol: protocol, verificationReason: reason, targetSequence: target, history: HistoryNotEvaluated, hops: slices.Clone(hops), signatureFacts: slices.Clone(signatures), signatureLayout: layout, hashUnsupported: hash == TargetHashUnsupported}
	if err := projection.validate(limits); err != nil {
		return Projection{}, err
	}
	return projection, nil
}

// NewRevisionFailureProjection seals a selected target whose current signature sets passed before inherited history failed.
func NewRevisionFailureProjection(protocol ProtocolClass, reason VerificationReason, current Projection, limits Limits) (Projection, error) {
	if !revisionFailureProtocolReasonAllowed(protocol, reason) || !current.Valid() || current.form != TargetSelected || current.protocol != ProtocolPASS || current.history != HistoryNotEvaluated {
		return Projection{}, newError(ErrorInternalContract)
	}
	projection := Projection{
		form: TargetSelected, protocol: protocol, verificationReason: reason,
		targetSequence: current.targetSequence, history: HistoryNotEvaluated,
		signatureFacts: slices.Clone(current.signatureFacts), signatureLayout: current.signatureLayout, revisionFailure: true,
	}
	if err := projection.validate(limits); err != nil {
		return Projection{}, err
	}
	return projection, nil
}

// revisionFailureProtocolReasonAllowed mirrors the closed service
// revision-outcome mapping: only reasons an inherited all-hop proof can
// produce, each under its Section 14.1 state.
func revisionFailureProtocolReasonAllowed(protocol ProtocolClass, reason VerificationReason) bool {
	switch reason {
	case VerificationReasonHashMismatch, VerificationReasonSignatureMismatch, VerificationReasonProviderTemporary,
		VerificationReasonUnsupportedAlgorithm, VerificationReasonProviderPermanent,
		VerificationReasonMissingKey, VerificationReasonInvalidKey, VerificationReasonRevokedKey,
		VerificationReasonAmbiguousKey, VerificationReasonUnsupportedKeyType, VerificationReasonKeyAlgorithmMismatch,
		VerificationReasonProviderContract, VerificationReasonLimitExceeded,
		VerificationReasonOutOfBandRequired, VerificationReasonInvalidRecipeJSON, VerificationReasonInvalidRecipe,
		VerificationReasonFromNotAuthentic, VerificationReasonBodyHistoryUnavailable,
		VerificationReasonFromSubdomainForbidden, VerificationReasonDomainPolicyTemporary,
		VerificationReasonDomainPolicyAmbiguous, VerificationReasonDomainPolicyInvalid,
		VerificationReasonMalformedProtocol, VerificationReasonInternalContract:
		want, ok := ProtocolForVerificationReason(reason)
		return ok && want == protocol
	default:
		return false
	}
}

// NewChainFailureProjection seals a selected target whose Draft-09 Section
// 14.4 Chain of Custody check failed before any signature was evaluated. The
// result is FAIL with custody_mismatch, next_domain_mismatch, or
// domain_alignment_mismatch; it carries no signature facts and no
// authenticated hops, so no policy finding can be derived from unverified
// flags.
func NewChainFailureProjection(reason VerificationReason, target uint64) (Projection, error) {
	projection := Projection{form: TargetSelected, protocol: ProtocolFAIL, verificationReason: reason, targetSequence: target, history: HistoryNotEvaluated, chainFailure: true}
	if err := projection.validate(DefaultLimits()); err != nil {
		return Projection{}, err
	}
	return projection, nil
}

// chainFailureReason reports whether reason is a Section 14.4 Chain of
// Custody failure that a chain-failure projection may carry.
func chainFailureReason(reason VerificationReason) bool {
	return reason == VerificationReasonCustodyMismatch || reason == VerificationReasonNextDomainMismatch ||
		reason == VerificationReasonDomainAlignmentMismatch
}

// NewUnavailableProjection seals one exact pre-target permanent-error projection.
func NewUnavailableProjection(reason PreTargetReason) (Projection, error) {
	if !reason.Known() {
		return Projection{}, newError(ErrorInvalidInput)
	}
	projection := Projection{form: TargetUnavailable, protocol: ProtocolPERMERROR, preTarget: reason, history: HistoryNotEvaluated}
	if err := projection.validate(DefaultLimits()); err != nil {
		return Projection{}, err
	}
	return projection, nil
}

// NewHistoricalProjection constructs an authenticated all-hop policy projection.
func NewHistoricalProjection(target uint64, coverage HistoryCoverage, hops []HopFact, limits Limits) (Projection, error) {
	projection := Projection{form: TargetSelected, protocol: ProtocolPASS, verificationReason: VerificationReasonNone, targetSequence: target, history: coverage, hops: slices.Clone(hops)}
	if err := projection.validate(limits); err != nil {
		return Projection{}, err
	}
	return projection, nil
}

// CompleteOriginHistory atomically upgrades authenticated current origin evidence to complete one-hop history.
func (p Projection) CompleteOriginHistory(limits Limits) (Projection, error) {
	if err := p.validate(limits); err != nil || p.history != HistoryNotEvaluated || p.targetSequence != 1 || p.protocol != ProtocolPASS || p.revisionFailure {
		return Projection{}, newError(ErrorInternalContract)
	}
	completed := p.Clone()
	completed.history = HistoryComplete
	if err := completed.validate(limits); err != nil {
		return Projection{}, err
	}
	return completed, nil
}

// newHistoricalProjection retains the package-local test seam.
func newHistoricalProjection(target uint64, coverage HistoryCoverage, hops []HopFact, limits Limits) (Projection, error) {
	return NewHistoricalProjection(target, coverage, hops, limits)
}

// validate enforces projection form, resource, and provenance invariants.
func (p Projection) validate(limits Limits) error {
	if limits.Validate() != nil {
		return newError(ErrorInvalidConfig)
	}
	if len(p.hops) > limits.MaxAuthenticatedHops {
		return newLimitError(limitNameAuthenticatedHops, limits.MaxAuthenticatedHops, len(p.hops))
	}
	if len(p.signatureFacts) > hardMaxSignatureFacts {
		return newError(ErrorInternalContract)
	}
	if p.hasReceivedDSN && !p.receivedDSN.Valid() || !p.hasReceivedDSN && p.receivedDSN != (ReceivedDSNFacts{}) {
		return newError(ErrorInternalContract)
	}
	if p.form == TargetUnavailable {
		return p.validateUnavailable()
	}
	return p.validateSelected()
}

// validateUnavailable enforces the exact zero-target permanent form.
func (p Projection) validateUnavailable() error {
	if p.protocol != ProtocolPERMERROR || p.verificationReason != "" || p.targetSequence != 0 || !p.preTarget.Known() || p.history != HistoryNotEvaluated || len(p.hops) != 0 || len(p.signatureFacts) != 0 || p.revisionFailure || p.chainFailure {
		return newError(ErrorInternalContract)
	}
	return nil
}

// validateSelected enforces current and historical selected-target invariants.
func (p Projection) validateSelected() error {
	if p.form != TargetSelected || !p.protocol.Known() || !p.verificationReason.Known() || (p.protocol != ProtocolLOCALPASS || p.history != HistoryIndeterminate || p.verificationReason != VerificationReasonNone) && !verificationReasonProtocolCoherent(p.protocol, p.verificationReason) || p.targetSequence == 0 || p.preTarget != "" || !p.history.Known() {
		return newError(ErrorInternalContract)
	}
	for _, fact := range p.signatureFacts {
		if !fact.Valid() {
			return newError(ErrorInternalContract)
		}
	}
	if p.history == HistoryNotEvaluated {
		return p.validateCurrent()
	}
	return p.validateHistory()
}

// validateCurrent enforces the current-only PASS authentication boundary.
func (p Projection) validateCurrent() error {
	if p.revisionFailure && p.chainFailure {
		return newError(ErrorInternalContract)
	}
	if p.revisionFailure {
		return p.validateRevisionFailure()
	}
	if p.chainFailure {
		return p.validateChainFailure()
	}
	if len(p.signatureFacts) == 0 {
		return newError(ErrorInternalContract)
	}
	if p.protocol == ProtocolPASS && len(p.hops) != 1 || p.protocol != ProtocolPASS && len(p.hops) != 0 {
		return newError(ErrorInternalContract)
	}
	if len(p.hops) == 1 && (p.hops[0].sequence != p.targetSequence || !p.hops[0].Valid() || p.hops[0].transition != currentTransition(p.targetSequence)) {
		return newError(ErrorInternalContract)
	}
	if !p.verificationReasonFactsCoherent() || !p.targetHashCoherent() {
		return newError(ErrorInternalContract)
	}
	return nil
}

// targetHashCoherent binds an unsupported target hash combination to its
// aggregate outcome: the service ranks the PERMERROR unsupported_algorithm of
// the hash ahead of every set-derived reason, so only PERMERROR with
// unsupported_algorithm or a higher-precedence permanent reason may carry it.
func (p Projection) targetHashCoherent() bool {
	if !p.hashUnsupported {
		return true
	}
	return p.protocol == ProtocolPERMERROR &&
		permanentProjectionReasonRank(p.verificationReason) <= permanentProjectionReasonRank(VerificationReasonUnsupportedAlgorithm)
}

// validateRevisionFailure distinguishes passing current-set evidence from
// an outcome-driving inherited failure: the current facts must combine to a
// Section 14.6 PASS under their layout.
func (p Projection) validateRevisionFailure() error {
	if !revisionFailureProtocolReasonAllowed(p.protocol, p.verificationReason) || len(p.hops) != 0 || len(p.signatureFacts) == 0 {
		return newError(ErrorInternalContract)
	}
	if outcome := p.signatureOutcome(); !outcome.Pass() {
		return newError(ErrorInternalContract)
	}
	return nil
}

// validateChainFailure admits only a FAIL Chain of Custody reason without
// signature facts or authenticated hops.
func (p Projection) validateChainFailure() error {
	if p.protocol != ProtocolFAIL || !chainFailureReason(p.verificationReason) || len(p.hops) != 0 || len(p.signatureFacts) != 0 || p.signatureLayout != (combine.Layout{}) {
		return newError(ErrorInternalContract)
	}
	return nil
}

// signatureOutcome recomputes the Draft-09 Section 14.6 combination of the
// sealed set facts under their layout: PASS, FAIL, TEMPERROR, or PERMERROR
// (a permanent error, including an unknown or disabled algorithm).
func (p Projection) signatureOutcome() combine.Outcome {
	intermediates := make([]combine.Result, len(p.signatureFacts))
	for index, fact := range p.signatureFacts {
		switch fact.status {
		case SetStatusPass:
			intermediates[index] = combine.ResultPass
		case SetStatusFail:
			intermediates[index] = combine.ResultFail
		case SetStatusTemperror:
			intermediates[index] = combine.ResultTempError
		default:
			intermediates[index] = combine.ResultPermError
		}
	}
	return combine.Signatures(p.signatureLayout, intermediates)
}

// verificationReasonFactsCoherent binds the aggregate reason to the exact
// Section 14.6 combination of the set facts. TEMPERROR and FAIL by
// signature_mismatch are signature outcomes; hash_mismatch cannot hide a
// permanent signature outcome; a PERMERROR reason must not rank behind the
// decisive set's reason when signatures are permanent, and a set-derived
// key or provider reason requires that decisive set.
func (p Projection) verificationReasonFactsCoherent() bool {
	outcome := p.signatureOutcome()
	if !outcome.Valid() {
		return false
	}
	switch p.protocol {
	case ProtocolPASS:
		return p.verificationReason == VerificationReasonNone && outcome.Result() == combine.ResultPass
	case ProtocolFAIL:
		if p.verificationReason == VerificationReasonSignatureMismatch {
			return outcome.Result() == combine.ResultFail
		}
		return outcome.Result() != combine.ResultPermError
	case ProtocolTEMPERROR:
		return p.verificationReason == VerificationReasonProviderTemporary && outcome.Result() == combine.ResultTempError
	case ProtocolPERMERROR:
		return p.eligiblePermanentPrimaryCoherent(outcome)
	default:
		return false
	}
}

// eligiblePermanentPrimaryCoherent locks permanent reason precedence against
// the decisive set (the first set carrying the combined result inside the
// first group whose result equals it). Pre-target reasons cannot be
// selected.
func (p Projection) eligiblePermanentPrimaryCoherent(outcome combine.Outcome) bool {
	if p.verificationReason == VerificationReasonMalformedMessage || p.verificationReason == VerificationReasonMalformedProtocol ||
		p.verificationReason == VerificationReasonDuplicateHashAlgorithm || p.verificationReason == VerificationReasonInvalidRecipeJSON ||
		p.verificationReason == VerificationReasonInvalidRecipe ||
		p.verificationReason == VerificationReasonDuplicateSelector ||
		p.verificationReason == VerificationReasonMissingProtocol || p.verificationReason == VerificationReasonSequenceInvalid {
		return false
	}
	setDerived := p.permanentReasonSetDerived()
	if outcome.Result() != combine.ResultPermError {
		return !setDerived
	}
	decisive := VerificationReason(p.signatureFacts[outcome.Decisive()].reason)
	if setDerived {
		return decisive == p.verificationReason
	}
	return permanentProjectionReasonRank(p.verificationReason) <= permanentProjectionReasonRank(decisive)
}

// permanentReasonSetDerived reports whether the aggregate permanent reason
// can only come from a decisive signature set. Key and provider reasons
// always do; unsupported_algorithm does unless the target hash combination
// is PERMERROR, its only non-set source on a selected target.
func (p Projection) permanentReasonSetDerived() bool {
	if p.verificationReason == VerificationReasonUnsupportedAlgorithm {
		return !p.hashUnsupported
	}
	return permanentSetReasonRank(p.verificationReason) >= 0
}

// permanentProjectionReasonRank mirrors authoritative permanent service precedence.
func permanentProjectionReasonRank(reason VerificationReason) int {
	for index, candidate := range []VerificationReason{
		VerificationReasonInternalContract, VerificationReasonLimitExceeded, VerificationReasonMalformedMessage,
		VerificationReasonMalformedProtocol, VerificationReasonDuplicateHashAlgorithm, VerificationReasonInvalidRecipeJSON,
		VerificationReasonInvalidRecipe,
		VerificationReasonDuplicateSelector, VerificationReasonMissingProtocol, VerificationReasonSequenceInvalid,
		VerificationReasonUnsupportedAlgorithm, VerificationReasonMissingKey, VerificationReasonRevokedKey,
		VerificationReasonUnsupportedKeyType, VerificationReasonKeyAlgorithmMismatch, VerificationReasonInvalidKey,
		VerificationReasonAmbiguousKey, VerificationReasonProviderPermanent, VerificationReasonProviderContract,
	} {
		if reason == candidate {
			return index
		}
	}
	return 0
}

// permanentSetReasonRank mirrors service precedence for set-derived permanent outcomes.
func permanentSetReasonRank(reason VerificationReason) int {
	switch reason {
	case VerificationReasonMissingKey:
		return 0
	case VerificationReasonRevokedKey:
		return 1
	case VerificationReasonUnsupportedKeyType:
		return 2
	case VerificationReasonKeyAlgorithmMismatch:
		return 3
	case VerificationReasonInvalidKey:
		return 4
	case VerificationReasonAmbiguousKey:
		return 5
	case VerificationReasonProviderPermanent:
		return 6
	case VerificationReasonProviderContract:
		return 7
	default:
		return -1
	}
}

// verificationReasonProtocolCoherent binds aggregate state to the one
// Section 14.1 class its reason belongs to.
func verificationReasonProtocolCoherent(protocol ProtocolClass, reason VerificationReason) bool {
	want, ok := ProtocolForVerificationReason(reason)
	return ok && protocol.Known() && want == protocol
}

// LocalPass seals authenticated transport without asserting full body history.
func (p Projection) LocalPass() (Projection, error) {
	if !p.Valid() || p.protocol != ProtocolPASS || p.history != HistoryIndeterminate {
		return Projection{}, newError(ErrorInternalContract)
	}
	p.protocol = ProtocolLOCALPASS
	if !p.Valid() {
		return Projection{}, newError(ErrorInternalContract)
	}
	return p, nil
}

// validateHistory enforces bounded explicit partial or contiguous complete history.
func (p Projection) validateHistory() error {
	if len(p.hops) == 0 || p.revisionFailure || p.chainFailure {
		return newError(ErrorInternalContract)
	}
	if len(p.signatureFacts) != 0 && !p.completedOriginEvidenceValid() {
		return newError(ErrorInternalContract)
	}
	if p.history == HistoryComplete || p.protocol == ProtocolLOCALPASS {
		if p.targetSequence != uint64(len(p.hops)) {
			return newError(ErrorInternalContract)
		}
	}
	previous := uint64(0)
	for index, hop := range p.hops {
		if !hop.Valid() || hop.sequence > p.targetSequence || hop.sequence <= previous {
			return newError(ErrorInternalContract)
		}
		if index == 0 && hop.sequence == 1 {
			if hop.transition != TransitionOrigin {
				return newError(ErrorInternalContract)
			}
		} else if hop.transition == TransitionOrigin {
			return newError(ErrorInternalContract)
		}
		if (p.history == HistoryComplete || p.protocol == ProtocolLOCALPASS) && (hop.sequence != uint64(index+1) || index > 0 && hop.transition == TransitionNotEvaluated) {
			return newError(ErrorInternalContract)
		}
		previous = hop.sequence
	}
	return nil
}

// completedOriginEvidenceValid restricts retained signature facts to one authenticated origin hop.
func (p Projection) completedOriginEvidenceValid() bool {
	return p.history == HistoryComplete && p.protocol == ProtocolPASS && p.verificationReason == VerificationReasonNone &&
		p.targetSequence == 1 && len(p.hops) == 1 && p.hops[0].sequence == 1 && p.hops[0].transition == TransitionOrigin &&
		p.verificationReasonFactsCoherent()
}

// currentTransition returns the only truthful transition for current-only verification.
func currentTransition(target uint64) TransitionState {
	if target == 1 {
		return TransitionOrigin
	}
	return TransitionNotEvaluated
}

// Valid reports whether the projection satisfies hard-limit invariants.
func (p Projection) Valid() bool { return p.validate(DefaultLimits()) == nil }

// IsZero reports whether the projection is uninitialized.
func (p Projection) IsZero() bool {
	return p.form == "" && p.protocol == "" && p.verificationReason == "" && p.targetSequence == 0 && p.preTarget == "" && p.history == "" && len(p.hops) == 0 && len(p.signatureFacts) == 0 && !p.revisionFailure && !p.chainFailure && !p.hasReceivedDSN
}

// WithReceivedDSN returns a copy of the sealed verification projection that
// also carries the closed received-DSN facts of the same inbound message, so
// that one evaluation yields one decision covering both.
func (p Projection) WithReceivedDSN(facts ReceivedDSNFacts) (Projection, error) {
	if p.IsZero() || !p.Valid() || !facts.Valid() {
		return Projection{}, newError(ErrorInvalidInput)
	}
	projection := p.Clone()
	projection.receivedDSN, projection.hasReceivedDSN = facts, true
	return projection, nil
}

// ReceivedDSN returns the received-DSN facts and whether the projection carries them.
func (p Projection) ReceivedDSN() (ReceivedDSNFacts, bool) {
	if !p.hasReceivedDSN {
		return ReceivedDSNFacts{}, false
	}
	return p.receivedDSN, true
}

// Form returns the exact target form.
func (p Projection) Form() TargetForm { return p.form }

// Protocol returns the authoritative protocol class.
func (p Projection) Protocol() ProtocolClass { return p.protocol }

// VerificationReason returns the authoritative aggregate reason for selected targets.
func (p Projection) VerificationReason() VerificationReason { return p.verificationReason }

// TargetSequence returns the authoritative target sequence.
func (p Projection) TargetSequence() uint64 { return p.targetSequence }

// PreTargetReason returns the bounded unavailable-target reason.
func (p Projection) PreTargetReason() PreTargetReason { return p.preTarget }

// HistoryCoverage returns the authenticated history coverage state.
func (p Projection) HistoryCoverage() HistoryCoverage { return p.history }

// Hops returns an independent authenticated-fact clone.
func (p Projection) Hops() []HopFact { return slices.Clone(p.hops) }

// SignatureFacts returns an independent pre-retention signature-fact clone.
func (p Projection) SignatureFacts() []SignatureFact { return slices.Clone(p.signatureFacts) }

// Clone returns an independent projection value with cloned collections.
func (p Projection) Clone() Projection {
	p.hops = slices.Clone(p.hops)
	p.signatureFacts = slices.Clone(p.signatureFacts)
	return p
}
