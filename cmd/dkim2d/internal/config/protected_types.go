package config

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"fmt"
	"io"
	"sync"

	"github.com/croessner/dkim2/cmd/dkim2d/internal/signingstore"
)

const protectedRedactedText = "dkim2d_protected_material"

// descriptorMetadata freezes the descriptor-native fields used for TOCTOU checks.
type descriptorMetadata struct {
	device    uint64
	inode     uint64
	typeBits  uint32
	uid       uint32
	modeBits  uint32
	linkCount uint64
	size      int64
	mtimeSec  int64
	mtimeNsec int64
	ctimeSec  int64
	ctimeNsec int64
}

// descriptorState freezes descriptor-native metadata.
type descriptorState struct {
	metadata descriptorMetadata
}

// protectedState owns all startup material through exactly one lifecycle phase.
type protectedState struct {
	mu sync.Mutex

	phase         protectedPhase
	borrowed      bool
	runtimeToken  *runtimeToken
	releasedToken *runtimeToken
	releasedBy    protectedPhase

	snapshot Snapshot

	capability                  [32]byte
	signCapability              [32]byte
	reviseCapability            [32]byte
	batchReviseCapability       [32]byte
	dsnSignCapability           [32]byte
	switchPostDSNSignCapability [32]byte
	dsnPropagateCapability      [32]byte
	serverTLS                   *tls.Config
	hasSign                     bool
	hasRevise                   bool
	hasBatchRevise              bool
	hasDSNSign                  bool
	hasSwitchPostDSNSign        bool
	hasDSNPropagate             bool
	signingStore                *signingstore.Runtime
	hmac                        [32]byte
	hasHMAC                     bool

	redisPassword              []byte
	redisSentinelPassword      []byte
	redisClientCertificatePEM  []byte
	redisClientKeyPEM          []byte
	rootCertificatesDER        [][]byte
	tracingRootCertificatesDER [][]byte
	datasourcePassword         []byte
	datasourceRootsDER         [][]byte
}

// protectedPhase identifies the single current material owner.
type protectedPhase uint8

const (
	protectedOwnedByPrebootstrap protectedPhase = iota + 1
	protectedPreparedForRuntime
	protectedOwnedByRuntime
	protectedReleased
)

// runtimeToken binds non-owning prepared handles to one exact owner transition.
type runtimeToken struct {
	marker byte
}

// Prebootstrap owns one validated configuration and protected generation before Fx starts.
type Prebootstrap struct {
	state *protectedState
}

// RuntimePreparation is one opaque commit token for a prepared runtime handoff.
type RuntimePreparation struct {
	state *protectedState
	token *runtimeToken
}

// ReplayStartupMaterial lends complete replay inputs only during prepared startup.
type ReplayStartupMaterial struct {
	state *protectedState
	token *runtimeToken
}

// ReplayMaterial is one callback-scoped view of cloned protected replay
// inputs. The HMAC key is always present. The Redis password, Sentinel
// password, client certificate, client key, and trust roots are nil unless
// the matching replay.redis path is configured; empty roots select the system
// trust store. Every returned slice is a callback-local clone that is zeroed
// when the lending callback returns, so callers must copy what they retain.
// The material lives behind a pointer so that no formatting verb, including
// the %p error path that bypasses Format, can render protected bytes.
type ReplayMaterial struct {
	lease *replayMaterialLease
}

// replayMaterialLease owns the callback-local clones of one replay borrow.
type replayMaterialLease struct {
	hmac                 []byte
	password             []byte
	sentinelPassword     []byte
	clientCertificatePEM []byte
	clientKeyPEM         []byte
	rootsDER             [][]byte
}

// HMAC returns the lent replay HMAC key clone.
func (m ReplayMaterial) HMAC() []byte {
	if m.lease == nil {
		return nil
	}
	return m.lease.hmac
}

// Password returns the lent data-path password clone, nil when not configured.
func (m ReplayMaterial) Password() []byte {
	if m.lease == nil {
		return nil
	}
	return m.lease.password
}

// SentinelPassword returns the lent Sentinel password clone, nil when not configured.
func (m ReplayMaterial) SentinelPassword() []byte {
	if m.lease == nil {
		return nil
	}
	return m.lease.sentinelPassword
}

// ClientCertificatePEM returns the lent client-certificate PEM clone, nil when not configured.
func (m ReplayMaterial) ClientCertificatePEM() []byte {
	if m.lease == nil {
		return nil
	}
	return m.lease.clientCertificatePEM
}

// ClientKeyPEM returns the lent client private-key PEM clone, nil when not configured.
func (m ReplayMaterial) ClientKeyPEM() []byte {
	if m.lease == nil {
		return nil
	}
	return m.lease.clientKeyPEM
}

// RootsDER returns the lent DER trust-root clones, empty for system roots.
func (m ReplayMaterial) RootsDER() [][]byte {
	if m.lease == nil {
		return nil
	}
	return m.lease.rootsDER
}

// clear zeroes and detaches every lent slice exactly once per borrow.
func (l *replayMaterialLease) clear() {
	for _, value := range [][]byte{l.hmac, l.password, l.sentinelPassword, l.clientCertificatePEM, l.clientKeyPEM} {
		clear(value)
	}
	for index := range l.rootsDER {
		clear(l.rootsDER[index])
		l.rootsDER[index] = nil
	}
}

// ReplayRuntimePreparation binds one startup replay borrow to its exact
// same-generation runtime preparation.
type ReplayRuntimePreparation struct {
	state *protectedState
	token *runtimeToken
}

// RuntimeMaterial owns one transferred protected generation during daemon runtime.
type RuntimeMaterial struct {
	state *protectedState
	token *runtimeToken
}

// ProcessCapability is a comparison-only opaque local authorization value.
type ProcessCapability struct {
	state *protectedState
	token *runtimeToken
}

// SignCapability is a comparison-only opaque originator authorization value.
type SignCapability struct {
	state *protectedState
	token *runtimeToken
}

// ReviseCapability is a comparison-only opaque revision authorization value.
type ReviseCapability struct {
	state *protectedState
	token *runtimeToken
}

// DSNSignCapability is a comparison-only opaque delivery-status authorization value.
type DSNSignCapability struct {
	state *protectedState
	token *runtimeToken
}

// SwitchPostDSNSignCapability is a comparison-only opaque delivery-status authorization value.
type SwitchPostDSNSignCapability struct {
	state *protectedState
	token *runtimeToken
}

// DSNPropagateCapability is a comparison-only opaque delivery-status
// propagation authorization value. It is distinct from every other route
// capability in both directions.
type DSNPropagateCapability struct {
	state *protectedState
	token *runtimeToken
}

// TracingStartupMaterial lends only the protected OTLP trust roots during startup.
type TracingStartupMaterial struct {
	state *protectedState
	token *runtimeToken
}

// SigningDatasourceMaterial lends network-provider credentials only during startup.
type SigningDatasourceMaterial struct {
	state *protectedState
	token *runtimeToken
}

// Snapshot returns the immutable typed configuration associated with this generation.
func (p *Prebootstrap) Snapshot() Snapshot {
	if p == nil || p.state == nil {
		return Snapshot{}
	}
	p.state.mu.Lock()
	defer p.state.mu.Unlock()
	if p.state.phase != protectedOwnedByPrebootstrap &&
		p.state.phase != protectedPreparedForRuntime {
		return Snapshot{}
	}
	return p.state.snapshot
}

// PrepareRuntime creates one token-bound set of non-owning startup/runtime handles.
func (p *Prebootstrap) PrepareRuntime() (*RuntimePreparation, error) {
	if p == nil || p.state == nil {
		return nil, newError(CodeProtectedClosed)
	}
	p.state.mu.Lock()
	defer p.state.mu.Unlock()
	if p.state.phase == protectedReleased {
		return nil, newError(CodeProtectedClosed)
	}
	if p.state.phase != protectedOwnedByPrebootstrap || p.state.runtimeToken != nil {
		return nil, newError(CodeProtectedTransferred)
	}
	token := &runtimeToken{marker: 1}
	p.state.runtimeToken = token
	p.state.phase = protectedPreparedForRuntime
	return &RuntimePreparation{state: p.state, token: token}, nil
}

// CommitRuntime atomically transfers ownership after every fallible startup step succeeds.
func (p *Prebootstrap) CommitRuntime(
	preparation *RuntimePreparation,
) (*RuntimeMaterial, error) {
	if p == nil || p.state == nil || preparation == nil ||
		preparation.state == nil || preparation.token == nil {
		return nil, newError(CodeProtectedTransferred)
	}
	p.state.mu.Lock()
	defer p.state.mu.Unlock()
	if p.state != preparation.state ||
		p.state.phase != protectedPreparedForRuntime ||
		p.state.runtimeToken != preparation.token ||
		p.state.borrowed {
		return nil, newError(CodeProtectedTransferred)
	}
	runtime := &RuntimeMaterial{state: p.state, token: preparation.token}
	p.state.phase = protectedOwnedByRuntime
	return runtime, nil
}

// Close releases material still owned by prebootstrap exactly once.
func (p *Prebootstrap) Close() error {
	if p == nil || p.state == nil {
		return nil
	}
	return p.state.releasePrebootstrap()
}

// StartupReplay returns the non-owning startup-only replay-material handle.
func (p *RuntimePreparation) StartupReplay() ReplayStartupMaterial {
	if p == nil {
		return ReplayStartupMaterial{}
	}
	return ReplayStartupMaterial{state: p.state, token: p.token}
}

// Snapshot returns the same-generation configuration only during preparation.
func (p *RuntimePreparation) Snapshot() Snapshot {
	if p == nil {
		return Snapshot{}
	}
	return ReplayStartupMaterial{state: p.state, token: p.token}.Snapshot()
}

// SigningDatasource returns the non-owning network-provider startup handle.
func (p *RuntimePreparation) SigningDatasource() SigningDatasourceMaterial {
	if p == nil {
		return SigningDatasourceMaterial{}
	}
	return SigningDatasourceMaterial{state: p.state, token: p.token}
}

// Use lends a fresh password and trust-root clone for synchronous construction.
func (m SigningDatasourceMaterial) Use(
	use func(password []byte, rootsDER [][]byte) error,
) (resultErr error) {
	if m.state == nil || m.token == nil || use == nil {
		return newError(CodeProtectedClosed)
	}
	m.state.mu.Lock()
	if m.state.phase != protectedPreparedForRuntime ||
		m.state.runtimeToken != m.token || m.state.borrowed ||
		len(m.state.datasourcePassword) == 0 || len(m.state.datasourceRootsDER) == 0 {
		m.state.mu.Unlock()
		return newError(CodeProtectedContent)
	}
	m.state.borrowed = true
	password := append([]byte(nil), m.state.datasourcePassword...)
	roots := cloneProtectedRoots(m.state.datasourceRootsDER)
	m.state.mu.Unlock()
	defer func() {
		panicValue := recover()
		clear(password)
		for index := range roots {
			clear(roots[index])
		}
		m.state.mu.Lock()
		m.state.borrowed = false
		m.state.mu.Unlock()
		if panicValue != nil {
			resultErr = newError(CodeProtectedContent)
		}
	}()
	if err := use(password, roots); err != nil {
		return newError(CodeProtectedContent)
	}
	return nil
}

// ProcessCapability returns the non-owning post-commit capability handle.
func (p *RuntimePreparation) ProcessCapability() ProcessCapability {
	if p == nil {
		return ProcessCapability{}
	}
	return ProcessCapability{state: p.state, token: p.token}
}

// SignCapability returns the non-owning post-commit originator capability.
func (p *RuntimePreparation) SignCapability() SignCapability {
	if p == nil {
		return SignCapability{}
	}
	return SignCapability{state: p.state, token: p.token}
}

// ReviseCapability returns the non-owning post-commit revision capability.
func (p *RuntimePreparation) ReviseCapability() ReviseCapability {
	if p == nil {
		return ReviseCapability{}
	}
	return ReviseCapability{state: p.state, token: p.token}
}

// DSNSignCapability returns the non-owning post-commit delivery-status capability.
func (p *RuntimePreparation) DSNSignCapability() DSNSignCapability {
	if p == nil {
		return DSNSignCapability{}
	}
	return DSNSignCapability{state: p.state, token: p.token}
}

// SwitchPostDSNSignCapability returns the non-owning post-commit delivery-status capability.
func (p *RuntimePreparation) SwitchPostDSNSignCapability() SwitchPostDSNSignCapability {
	if p == nil {
		return SwitchPostDSNSignCapability{}
	}
	return SwitchPostDSNSignCapability{state: p.state, token: p.token}
}

// DSNPropagateCapability returns the non-owning post-commit propagation capability.
func (p *RuntimePreparation) DSNPropagateCapability() DSNPropagateCapability {
	if p == nil {
		return DSNPropagateCapability{}
	}
	return DSNPropagateCapability{state: p.state, token: p.token}
}

// ServerTLSConfig returns a private clone of the validated TLS 1.3 server configuration.
func (p *RuntimePreparation) ServerTLSConfig() *tls.Config {
	if p == nil || p.state == nil || p.token == nil {
		return nil
	}
	p.state.mu.Lock()
	defer p.state.mu.Unlock()
	if p.state.phase != protectedPreparedForRuntime || p.state.runtimeToken != p.token ||
		p.state.borrowed || p.state.serverTLS == nil {
		return nil
	}
	return p.state.serverTLS.Clone()
}

// SigningStore returns the same-generation reload runtime only while runtime
// preparation owns the handoff and at least one configured consumer needs the
// datasource. A generation configured solely for received-DSN locality
// receives the same store: it resolves local authority through it and never
// reaches a private key, because no signing route is composed over it.
func (p *RuntimePreparation) SigningStore() *signingstore.Runtime {
	if p == nil || p.state == nil || p.token == nil {
		return nil
	}
	p.state.mu.Lock()
	defer p.state.mu.Unlock()
	if p.state.phase != protectedPreparedForRuntime ||
		p.state.runtimeToken != p.token ||
		!signingDatasourceConsumed(
			p.state.hasSign || p.state.hasRevise || p.state.hasBatchRevise || p.state.hasDSNSign || p.state.hasSwitchPostDSNSign ||
				p.state.hasDSNPropagate,
			p.state.snapshot.ProcessDefaultTenant(),
		) {
		return nil
	}
	return p.state.signingStore
}

// ReplayRuntime returns one atomic same-generation replay preparation.
func (p *RuntimePreparation) ReplayRuntime() ReplayRuntimePreparation {
	if p == nil {
		return ReplayRuntimePreparation{}
	}
	return ReplayRuntimePreparation{state: p.state, token: p.token}
}

// TracingMaterial returns the non-owning startup tracing trust handle.
func (p *RuntimePreparation) TracingMaterial() TracingStartupMaterial {
	if p == nil {
		return TracingStartupMaterial{}
	}
	return TracingStartupMaterial{state: p.state, token: p.token}
}

// UseRoots lends a fresh callback-scoped copy of the tracing trust roots.
func (m TracingStartupMaterial) UseRoots(use func(rootsDER [][]byte) error) (resultErr error) {
	if m.state == nil || m.token == nil || use == nil {
		return newError(CodeProtectedClosed)
	}
	m.state.mu.Lock()
	if m.state.phase != protectedPreparedForRuntime ||
		m.state.runtimeToken != m.token || m.state.borrowed ||
		len(m.state.tracingRootCertificatesDER) == 0 {
		m.state.mu.Unlock()
		return newError(CodeProtectedClosed)
	}
	m.state.borrowed = true
	roots := cloneProtectedRoots(m.state.tracingRootCertificatesDER)
	m.state.mu.Unlock()
	defer func() {
		panicValue := recover()
		for index := range roots {
			clear(roots[index])
			roots[index] = nil
		}
		m.state.mu.Lock()
		m.state.borrowed = false
		m.state.mu.Unlock()
		if panicValue != nil {
			resultErr = newError(CodeProtectedContent)
		}
	}()
	if err := use(roots); err != nil {
		return newError(CodeProtectedContent)
	}
	return nil
}

// Snapshot returns the immutable configuration only while startup is prepared.
func (m ReplayStartupMaterial) Snapshot() Snapshot {
	if m.state == nil || m.token == nil {
		return Snapshot{}
	}
	m.state.mu.Lock()
	defer m.state.mu.Unlock()
	if m.state.phase != protectedPreparedForRuntime ||
		m.state.runtimeToken != m.token {
		return Snapshot{}
	}
	return m.state.snapshot
}

// Snapshot returns the immutable configuration only while replay startup is prepared.
func (m ReplayRuntimePreparation) Snapshot() Snapshot {
	return ReplayStartupMaterial(m).Snapshot()
}

// UseReplayMaterial lends complete callback-scoped material before commit.
func (m ReplayRuntimePreparation) UseReplayMaterial(use func(material ReplayMaterial) error) error {
	return ReplayStartupMaterial(m).UseReplayMaterial(use)
}

// Snapshot returns the immutable typed runtime configuration.
func (r *RuntimeMaterial) Snapshot() Snapshot {
	if r == nil || r.state == nil {
		return Snapshot{}
	}
	r.state.mu.Lock()
	defer r.state.mu.Unlock()
	if r.state.phase != protectedOwnedByRuntime ||
		r.state.runtimeToken != r.token {
		return Snapshot{}
	}
	return r.state.snapshot
}

// UseReplayMaterial lends protected replay inputs only for synchronous
// startup construction. Every slice reachable from the lent ReplayMaterial is
// a fresh callback-local clone that is zeroed when the callback returns or
// panics; the callback must copy whatever it retains.
func (m ReplayStartupMaterial) UseReplayMaterial(use func(material ReplayMaterial) error) (resultErr error) {
	if m.state == nil || m.token == nil || use == nil {
		return newError(CodeProtectedClosed)
	}
	m.state.mu.Lock()
	if m.state.phase != protectedPreparedForRuntime ||
		m.state.runtimeToken != m.token ||
		m.state.borrowed {
		m.state.mu.Unlock()
		return newError(CodeProtectedClosed)
	}
	if !m.state.hasHMAC {
		m.state.mu.Unlock()
		return newError(CodeProtectedContent)
	}
	m.state.borrowed = true
	lease := &replayMaterialLease{
		hmac:                 append([]byte(nil), m.state.hmac[:]...),
		password:             cloneOptionalProtected(m.state.redisPassword),
		sentinelPassword:     cloneOptionalProtected(m.state.redisSentinelPassword),
		clientCertificatePEM: cloneOptionalProtected(m.state.redisClientCertificatePEM),
		clientKeyPEM:         cloneOptionalProtected(m.state.redisClientKeyPEM),
		rootsDER:             cloneProtectedRoots(m.state.rootCertificatesDER),
	}
	m.state.mu.Unlock()
	defer func() {
		panicValue := recover()
		lease.clear()
		m.state.mu.Lock()
		m.state.borrowed = false
		m.state.mu.Unlock()
		if panicValue != nil {
			resultErr = newError(CodeProtectedContent)
		}
	}()
	if err := use(ReplayMaterial{lease: lease}); err != nil {
		return newError(CodeProtectedContent)
	}
	return nil
}

// Close releases runtime-owned material exactly once.
func (r *RuntimeMaterial) Close() error {
	if r == nil || r.state == nil {
		return nil
	}
	return r.state.releaseRuntime(r.token)
}

// Equal performs a length-hiding constant-time comparison against one candidate.
func (c ProcessCapability) Equal(candidate []byte) bool {
	if c.state == nil || c.token == nil {
		return false
	}
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	if c.state.phase != protectedOwnedByRuntime ||
		c.state.runtimeToken != c.token {
		return false
	}
	var padded [32]byte
	copy(padded[:], candidate)
	valueEqual := subtle.ConstantTimeCompare(c.state.capability[:], padded[:])
	return len(candidate) == len(padded) && valueEqual == 1
}

// Equal performs an exact constant-time originator capability comparison.
func (c SignCapability) Equal(candidate []byte) bool {
	return equalProtectedCapability(c.state, c.token, candidate, protectedSign)
}

// Equal performs an exact constant-time revision capability comparison.
func (c ReviseCapability) Equal(candidate []byte) bool {
	return equalProtectedCapability(c.state, c.token, candidate, protectedRevise)
}

// Equal performs an exact constant-time delivery-status capability comparison.
func (c DSNSignCapability) Equal(candidate []byte) bool {
	return equalProtectedCapability(c.state, c.token, candidate, protectedDSNSign)
}

// Equal performs an exact constant-time delivery-status capability comparison.
func (c SwitchPostDSNSignCapability) Equal(candidate []byte) bool {
	return equalProtectedCapability(c.state, c.token, candidate, protectedSwitchPostDSNSign)
}

// Equal performs an exact constant-time propagation capability comparison.
func (c DSNPropagateCapability) Equal(candidate []byte) bool {
	return equalProtectedCapability(c.state, c.token, candidate, protectedDSNPropagate)
}

type protectedCapabilityKind uint8

const (
	protectedSign protectedCapabilityKind = iota + 1
	protectedRevise
	protectedBatchRevise
	protectedDSNSign
	protectedSwitchPostDSNSign
	protectedDSNPropagate
)

// equalProtectedCapability compares one enabled role without revealing length.
func equalProtectedCapability(
	state *protectedState,
	token *runtimeToken,
	candidate []byte,
	kind protectedCapabilityKind,
) bool {
	if state == nil || token == nil {
		return false
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.phase != protectedOwnedByRuntime ||
		state.runtimeToken != token {
		return false
	}
	var expected *[32]byte
	switch kind {
	case protectedSign:
		if !state.hasSign {
			return false
		}
		expected = &state.signCapability
	case protectedRevise:
		if !state.hasRevise {
			return false
		}
		expected = &state.reviseCapability
	case protectedBatchRevise:
		if !state.hasBatchRevise {
			return false
		}
		expected = &state.batchReviseCapability
	case protectedDSNSign:
		if !state.hasDSNSign {
			return false
		}
		expected = &state.dsnSignCapability
	case protectedSwitchPostDSNSign:
		if !state.hasSwitchPostDSNSign {
			return false
		}
		expected = &state.switchPostDSNSignCapability
	case protectedDSNPropagate:
		if !state.hasDSNPropagate {
			return false
		}
		expected = &state.dsnPropagateCapability
	default:
		return false
	}
	var padded [32]byte
	copy(padded[:], candidate)
	valueEqual := subtle.ConstantTimeCompare(expected[:], padded[:])
	return len(candidate) == len(padded) && valueEqual == 1
}

// releasePrebootstrap clears material while prebootstrap still owns prepared state.
func (s *protectedState) releasePrebootstrap() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.phase == protectedReleased {
		if s.releasedBy == protectedOwnedByPrebootstrap {
			return nil
		}
		return newError(CodeProtectedTransferred)
	}
	if s.borrowed {
		return newError(CodeProtectedTransferred)
	}
	if s.phase != protectedOwnedByPrebootstrap &&
		s.phase != protectedPreparedForRuntime {
		return newError(CodeProtectedTransferred)
	}
	s.clearProtected(protectedOwnedByPrebootstrap)
	return nil
}

// releaseRuntime clears material through the sole committed runtime owner.
func (s *protectedState) releaseRuntime(token *runtimeToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.phase == protectedReleased {
		if s.releasedBy == protectedOwnedByRuntime &&
			token != nil && s.releasedToken == token {
			return nil
		}
		return newError(CodeProtectedTransferred)
	}
	if s.borrowed || token == nil ||
		s.phase != protectedOwnedByRuntime ||
		s.runtimeToken != token {
		return newError(CodeProtectedTransferred)
	}
	s.clearProtected(protectedOwnedByRuntime)
	return nil
}

// clearProtected zeroizes owned byte backings before dropping all references.
func (s *protectedState) clearProtected(releasedBy protectedPhase) {
	if s.runtimeToken != nil {
		s.runtimeToken.marker = 0
	}
	s.releasedToken = s.runtimeToken
	s.runtimeToken = nil
	s.capability = [32]byte{}
	s.signCapability = [32]byte{}
	s.reviseCapability = [32]byte{}
	s.batchReviseCapability = [32]byte{}
	s.dsnSignCapability = [32]byte{}
	s.switchPostDSNSignCapability = [32]byte{}
	s.dsnPropagateCapability = [32]byte{}
	s.hasSign = false
	s.hasRevise = false
	s.hasBatchRevise = false
	s.hasDSNSign = false
	s.hasSwitchPostDSNSign = false
	s.hasDSNPropagate = false
	s.serverTLS = nil
	if s.signingStore != nil {
		_ = s.signingStore.Close(context.Background())
		s.signingStore = nil
	}
	s.hmac = [32]byte{}
	s.hasHMAC = false
	clear(s.redisPassword)
	clear(s.redisSentinelPassword)
	clear(s.redisClientCertificatePEM)
	clear(s.redisClientKeyPEM)
	for index := range s.rootCertificatesDER {
		clear(s.rootCertificatesDER[index])
		s.rootCertificatesDER[index] = nil
	}
	clear(s.datasourcePassword)
	for index := range s.datasourceRootsDER {
		clear(s.datasourceRootsDER[index])
		s.datasourceRootsDER[index] = nil
	}
	for index := range s.tracingRootCertificatesDER {
		clear(s.tracingRootCertificatesDER[index])
		s.tracingRootCertificatesDER[index] = nil
	}
	s.redisPassword = nil
	s.redisSentinelPassword = nil
	s.redisClientCertificatePEM = nil
	s.redisClientKeyPEM = nil
	s.rootCertificatesDER = nil
	s.datasourcePassword = nil
	s.datasourceRootsDER = nil
	s.tracingRootCertificatesDER = nil
	s.snapshot = Snapshot{}
	s.releasedBy = releasedBy
	s.phase = protectedReleased
}

// cloneProtectedRoots creates a callback-local deep copy of parsed trust roots.
func cloneProtectedRoots(input [][]byte) [][]byte {
	cloned := make([][]byte, len(input))
	for index := range input {
		cloned[index] = append([]byte(nil), input[index]...)
	}
	return cloned
}

// cloneOptionalProtected returns a callback-local copy, or nil for absent
// optional material so that callers can distinguish "not configured".
func cloneOptionalProtected(input []byte) []byte {
	if len(input) == 0 {
		return nil
	}
	return append([]byte(nil), input...)
}

// validateProtectedSeparation rejects equal secrets across distinct roles.
//
//nolint:gocyclo // Explicit pairwise secret-separation checks are security invariants.
func validateProtectedSeparation(state *protectedState) error {
	if state == nil {
		return newError(CodeInternal)
	}
	if err := distinctProtectedKeys(state); err != nil {
		return err
	}
	passwords := [][]byte{
		state.redisPassword,
		state.redisSentinelPassword,
		state.datasourcePassword,
	}
	for left := range passwords {
		for right := left + 1; right < len(passwords); right++ {
			if len(passwords[left]) > 0 && bytes.Equal(passwords[left], passwords[right]) {
				return newError(CodeProtectedContent)
			}
		}
	}
	for _, password := range passwords {
		if len(password) != exactKeyBytes {
			continue
		}
		for _, key := range enabledProtectedKeys(state) {
			if bytes.Equal(key[:], password) {
				return newError(CodeProtectedContent)
			}
		}
	}
	return nil
}

// enabledProtectedKeys returns every enabled exact-length protected key in
// one place, so that adding a route capability cannot silently escape the
// distinctness rule.
func enabledProtectedKeys(state *protectedState) []*[32]byte {
	keys := []*[32]byte{&state.capability}
	if state.hasSign {
		keys = append(keys, &state.signCapability)
	}
	if state.hasRevise {
		keys = append(keys, &state.reviseCapability)
	}
	if state.hasBatchRevise {
		keys = append(keys, &state.batchReviseCapability)
	}
	if state.hasDSNSign {
		keys = append(keys, &state.dsnSignCapability)
	}
	if state.hasSwitchPostDSNSign {
		keys = append(keys, &state.switchPostDSNSignCapability)
	}
	if state.hasDSNPropagate {
		keys = append(keys, &state.dsnPropagateCapability)
	}
	if state.hasHMAC {
		keys = append(keys, &state.hmac)
	}
	return keys
}

// distinctProtectedKeys refuses any two enabled protected keys that share
// their exact value, so that no route can be reached with the credential of
// another route.
func distinctProtectedKeys(state *protectedState) error {
	keys := enabledProtectedKeys(state)
	for left := range keys {
		for right := left + 1; right < len(keys); right++ {
			if bytes.Equal(keys[left][:], keys[right][:]) {
				return newError(CodeProtectedContent)
			}
		}
	}
	return nil
}

// String returns a constant content-free owner representation.
func (Prebootstrap) String() string { return protectedRedactedText }

// GoString returns a constant content-free owner representation.
func (Prebootstrap) GoString() string { return protectedRedactedText }

// Format prevents formatting verbs from exposing protected material.
func (Prebootstrap) Format(state fmt.State, _ rune) { writeProtectedRedacted(state) }

// MarshalJSON rejects serialization of protected material.
func (Prebootstrap) MarshalJSON() ([]byte, error) { return nil, newError(CodeSerialization) }

// MarshalText rejects serialization of protected material.
func (Prebootstrap) MarshalText() ([]byte, error) { return nil, newError(CodeSerialization) }

// String returns a constant content-free preparation representation.
func (RuntimePreparation) String() string { return protectedRedactedText }

// GoString returns a constant content-free preparation representation.
func (RuntimePreparation) GoString() string { return protectedRedactedText }

// Format prevents formatting verbs from exposing preparation state.
func (RuntimePreparation) Format(state fmt.State, _ rune) { writeProtectedRedacted(state) }

// MarshalJSON rejects serialization of prepared protected handles.
func (RuntimePreparation) MarshalJSON() ([]byte, error) {
	return nil, newError(CodeSerialization)
}

// MarshalText rejects text serialization of prepared protected handles.
func (RuntimePreparation) MarshalText() ([]byte, error) {
	return nil, newError(CodeSerialization)
}

// String returns a constant content-free startup-replay representation.
func (ReplayStartupMaterial) String() string { return protectedRedactedText }

// GoString returns a constant content-free startup-replay representation.
func (ReplayStartupMaterial) GoString() string { return protectedRedactedText }

// Format prevents formatting verbs from exposing startup replay state.
func (ReplayStartupMaterial) Format(state fmt.State, _ rune) { writeProtectedRedacted(state) }

// MarshalJSON rejects serialization of startup replay material.
func (ReplayStartupMaterial) MarshalJSON() ([]byte, error) {
	return nil, newError(CodeSerialization)
}

// MarshalText rejects text serialization of startup replay material.
func (ReplayStartupMaterial) MarshalText() ([]byte, error) {
	return nil, newError(CodeSerialization)
}

// String returns a constant content-free replay-material representation.
func (ReplayMaterial) String() string { return protectedRedactedText }

// GoString returns a constant content-free replay-material representation.
func (ReplayMaterial) GoString() string { return protectedRedactedText }

// Format prevents formatting verbs from exposing lent replay material.
func (ReplayMaterial) Format(state fmt.State, _ rune) { writeProtectedRedacted(state) }

// MarshalJSON rejects serialization of lent replay material.
func (ReplayMaterial) MarshalJSON() ([]byte, error) {
	return nil, newError(CodeSerialization)
}

// MarshalText rejects text serialization of lent replay material.
func (ReplayMaterial) MarshalText() ([]byte, error) {
	return nil, newError(CodeSerialization)
}

// String returns a constant content-free replay-preparation representation.
func (ReplayRuntimePreparation) String() string { return protectedRedactedText }

// GoString returns a constant content-free replay-preparation representation.
func (ReplayRuntimePreparation) GoString() string { return protectedRedactedText }

// Format prevents formatting verbs from exposing replay preparation state.
func (ReplayRuntimePreparation) Format(state fmt.State, _ rune) {
	writeProtectedRedacted(state)
}

// MarshalJSON rejects serialization of replay preparation state.
func (ReplayRuntimePreparation) MarshalJSON() ([]byte, error) {
	return nil, newError(CodeSerialization)
}

// MarshalText rejects text serialization of replay preparation state.
func (ReplayRuntimePreparation) MarshalText() ([]byte, error) {
	return nil, newError(CodeSerialization)
}

// String returns a constant content-free owner representation.
func (RuntimeMaterial) String() string { return protectedRedactedText }

// GoString returns a constant content-free owner representation.
func (RuntimeMaterial) GoString() string { return protectedRedactedText }

// Format prevents formatting verbs from exposing protected material.
func (RuntimeMaterial) Format(state fmt.State, _ rune) { writeProtectedRedacted(state) }

// MarshalJSON rejects serialization of protected material.
func (RuntimeMaterial) MarshalJSON() ([]byte, error) { return nil, newError(CodeSerialization) }

// MarshalText rejects serialization of protected material.
func (RuntimeMaterial) MarshalText() ([]byte, error) { return nil, newError(CodeSerialization) }

// String returns a constant content-free capability representation.
func (ProcessCapability) String() string { return protectedRedactedText }

// GoString returns a constant content-free capability representation.
func (ProcessCapability) GoString() string { return protectedRedactedText }

// Format prevents formatting verbs from exposing capability bytes.
func (ProcessCapability) Format(state fmt.State, _ rune) { writeProtectedRedacted(state) }

// MarshalJSON rejects serialization of capability bytes.
func (ProcessCapability) MarshalJSON() ([]byte, error) { return nil, newError(CodeSerialization) }

// MarshalText rejects serialization of capability bytes.
func (ProcessCapability) MarshalText() ([]byte, error) { return nil, newError(CodeSerialization) }

// String returns a constant content-free signing-capability representation.
func (SignCapability) String() string { return protectedRedactedText }

// GoString returns a constant content-free signing-capability representation.
func (SignCapability) GoString() string { return protectedRedactedText }

// Format prevents formatting verbs from exposing signing capability bytes.
func (SignCapability) Format(state fmt.State, _ rune) { writeProtectedRedacted(state) }

// MarshalJSON rejects serialization of signing capability bytes.
func (SignCapability) MarshalJSON() ([]byte, error) { return nil, newError(CodeSerialization) }

// MarshalText rejects serialization of signing capability bytes.
func (SignCapability) MarshalText() ([]byte, error) { return nil, newError(CodeSerialization) }

// String returns a constant content-free revision-capability representation.
func (ReviseCapability) String() string { return protectedRedactedText }

// GoString returns a constant content-free revision-capability representation.
func (ReviseCapability) GoString() string { return protectedRedactedText }

// Format prevents formatting verbs from exposing revision capability bytes.
func (ReviseCapability) Format(state fmt.State, _ rune) { writeProtectedRedacted(state) }

// MarshalJSON rejects serialization of revision capability bytes.
func (ReviseCapability) MarshalJSON() ([]byte, error) { return nil, newError(CodeSerialization) }

// MarshalText rejects serialization of revision capability bytes.
func (ReviseCapability) MarshalText() ([]byte, error) { return nil, newError(CodeSerialization) }

// String returns a constant content-free delivery-status capability representation.
func (DSNSignCapability) String() string { return protectedRedactedText }

// GoString returns a constant content-free delivery-status capability representation.
func (DSNSignCapability) GoString() string { return protectedRedactedText }

// Format prevents formatting verbs from exposing the delivery-status capability.
func (DSNSignCapability) Format(state fmt.State, _ rune) { writeProtectedRedacted(state) }

// MarshalJSON rejects serialization of the delivery-status capability.
func (DSNSignCapability) MarshalJSON() ([]byte, error) { return nil, newError(CodeSerialization) }

// MarshalText rejects text serialization of the delivery-status capability.
func (DSNSignCapability) MarshalText() ([]byte, error) { return nil, newError(CodeSerialization) }

// String returns a constant content-free delivery-status capability representation.
func (SwitchPostDSNSignCapability) String() string { return protectedRedactedText }

// GoString returns a constant content-free delivery-status capability representation.
func (SwitchPostDSNSignCapability) GoString() string { return protectedRedactedText }

// Format prevents formatting verbs from exposing the delivery-status capability.
func (SwitchPostDSNSignCapability) Format(state fmt.State, _ rune) { writeProtectedRedacted(state) }

// MarshalJSON rejects serialization of the delivery-status capability.
func (SwitchPostDSNSignCapability) MarshalJSON() ([]byte, error) {
	return nil, newError(CodeSerialization)
}

// MarshalText rejects text serialization of the delivery-status capability.
func (SwitchPostDSNSignCapability) MarshalText() ([]byte, error) {
	return nil, newError(CodeSerialization)
}

// String returns a constant content-free propagation capability representation.
func (DSNPropagateCapability) String() string { return protectedRedactedText }

// GoString returns a constant content-free propagation capability representation.
func (DSNPropagateCapability) GoString() string { return protectedRedactedText }

// Format prevents formatting verbs from exposing the propagation capability.
func (DSNPropagateCapability) Format(state fmt.State, _ rune) { writeProtectedRedacted(state) }

// MarshalJSON rejects serialization of the propagation capability.
func (DSNPropagateCapability) MarshalJSON() ([]byte, error) { return nil, newError(CodeSerialization) }

// MarshalText rejects text serialization of the propagation capability.
func (DSNPropagateCapability) MarshalText() ([]byte, error) { return nil, newError(CodeSerialization) }

// writeProtectedRedacted emits only the fixed protected-material marker.
func writeProtectedRedacted(state fmt.State) {
	_, _ = io.WriteString(state, protectedRedactedText)
}

// String returns a constant content-free protected-state representation.
func (*protectedState) String() string { return protectedRedactedText }

// GoString returns a constant content-free protected-state representation.
func (*protectedState) GoString() string { return protectedRedactedText }

// Format prevents formatting verbs from exposing protected state.
func (*protectedState) Format(state fmt.State, _ rune) { writeProtectedRedacted(state) }

// MarshalJSON rejects serialization of protected state.
func (*protectedState) MarshalJSON() ([]byte, error) { return nil, newError(CodeSerialization) }

// MarshalText rejects serialization of protected state.
func (*protectedState) MarshalText() ([]byte, error) { return nil, newError(CodeSerialization) }
