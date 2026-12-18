package datasourceadmin

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const digestTestID = "aebagbafaydqqcikbmga2dqpca"

const testHandleRSA = "handle-rsa"

// TestPlanDigestGoldenEmptyAndSourceV2 freezes exact typed key-free framing.
func TestPlanDigestGoldenEmptyAndSourceV2(t *testing.T) {
	empty := planFixture(nil, 0, 1)
	emptyDigest, err := NewPlanDigest(empty)
	if err != nil {
		t.Fatal("empty plan rejected")
	}
	if got := hex.EncodeToString(emptyDigest.value[:]); got != "941d89e09537dd0450bd62113697ed10860d875727337eaa12cae870966ccb00" {
		t.Fatalf("empty plan digest = %s", got)
	}
	rows := deterministicRows(t)
	current, err := NewSnapshot(SchemaVersionV2, 7, rows)
	if err != nil {
		t.Fatal("source v2 fixture rejected")
	}
	defer current.Close() //nolint:errcheck // Test cleanup has no recovery.
	currentSource, err := current.PlanSource(t.Context())
	if err != nil {
		t.Fatal("source projection rejected")
	}
	defer currentSource.Close() //nolint:errcheck // Test cleanup has no recovery.
	source := planFixture(currentSource, 7, 9)
	sourceDigest, err := NewPlanDigest(source)
	if err != nil {
		t.Fatal("source v2 plan rejected")
	}
	if got := hex.EncodeToString(sourceDigest.value[:]); got != "015695b703db350757c7efd8fa9c10cff1f56893a624052ca48465c80ed66a48" {
		t.Fatalf("source v2 plan digest = %s", got)
	}
	other, err := NewSnapshot(SchemaVersionV2, 7, deterministicRows(t))
	if err != nil {
		t.Fatal("second source fixture rejected")
	}
	defer other.Close() //nolint:errcheck // Test cleanup has no recovery.
	otherSource, err := other.PlanSource(t.Context())
	if err != nil {
		t.Fatal("second source projection rejected")
	}
	defer otherSource.Close() //nolint:errcheck // Test cleanup has no recovery.
	otherDigest, err := NewPlanDigest(planFixture(otherSource, 7, 9))
	if err != nil || !sourceDigest.Equal(otherDigest) {
		t.Fatal("source plan digest included private PKCS8")
	}
}

// TestCandidateDigestGoldenRSAEd25519Nullable freezes class and field grammar.
func TestCandidateDigestGoldenRSAEd25519Nullable(t *testing.T) {
	rows := deterministicRows(t)
	rsaPKCS8, err := base64.StdEncoding.DecodeString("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")
	if err != nil {
		t.Fatal("decode fixed RSA PKCS8")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(rsaPKCS8)
	rsaKey, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok {
		t.Fatal("parse fixed RSA PKCS8")
	}
	rsaSPKI, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal("marshal fixed RSA SPKI")
	}
	rows.Handles = append(rows.Handles, HandleRow{ID: testHandleRSA})
	rows.Credentials = append(rows.Credentials, CredentialRow{ProfileID: testProfileID, Algorithm: algorithmRSASHA256, Selector: "selector-rsa", PublicSPKI: rsaSPKI, HandleID: testHandleRSA})
	rows.KeyMaterial = append(rows.KeyMaterial, KeyMaterialRow{TenantID: testTenant, Domain: testDomain, Use: profileUseOriginator, HandleID: testHandleRSA, Algorithm: algorithmRSASHA256, PublicSPKI: append([]byte(nil), rsaSPKI...), PrivatePKCS8: rsaPKCS8})
	snapshot, err := NewSnapshot(SchemaVersionV3, 9, rows)
	if err != nil {
		t.Fatal("canonical dual-algorithm snapshot rejected")
	}
	content, err := NewCandidateContent(snapshot)
	if err != nil {
		t.Fatal("canonical dual-algorithm candidate content rejected")
	}
	candidate, err := NewPublicationEnvelope(digestTestID, content)
	if err != nil {
		_ = content.Close()
		t.Fatal("canonical dual-algorithm publication envelope rejected")
	}
	defer candidate.Close() //nolint:errcheck // Test cleanup has no recovery.
	digest := candidate.Digest()
	if got := hex.EncodeToString(digest.value[:]); got != "d33e5ba65967fd9c6517ffe5c04ba189396fe23cb658268bdc3b2d762e44520d" {
		t.Fatalf("candidate digest = %s", got)
	}
}

// TestSourceProjectionOmitsPrivateFieldEntirely freezes the v2 key-free row ending.
func TestSourceProjectionOmitsPrivateFieldEntirely(t *testing.T) {
	rows := Rows{KeyMaterial: []KeyMaterialRow{{TenantID: testTenant, Domain: testDomain, Use: profileUseOriginator, HandleID: "handle", Algorithm: algorithmRSASHA256, PublicSPKI: []byte{1}, PrivatePKCS8: []byte{2}}}}
	first := sha256.New()
	writeSourceRows(first, rows)
	rows.KeyMaterial[0].PrivatePKCS8[0] = 3
	second := sha256.New()
	writeSourceRows(second, rows)
	if hex.EncodeToString(first.Sum(nil)) != hex.EncodeToString(second.Sum(nil)) {
		t.Fatal("source projection included private-key bytes")
	}
	withPrivate := sha256.New()
	writeCandidateRows(withPrivate, rows, true)
	withoutPrivate := sha256.New()
	writeCandidateRows(withoutPrivate, rows, false)
	if hex.EncodeToString(withPrivate.Sum(nil)) == hex.EncodeToString(withoutPrivate.Sum(nil)) {
		t.Fatal("source projection emitted a zero-length private-key frame")
	}
}

// TestOperationIDRejectsAlternateTailBitsAndZero freezes canonical base32.
func TestOperationIDRejectsAlternateTailBitsAndZero(t *testing.T) {
	for _, invalid := range []string{"aaaaaaaaaaaaaaaaaaaaaaaaaa", "aebagbafaydqqcikbmga2dqpcc", "AEBAGBAFAYDQQCIKBMGA2DQPCA"} {
		if validOperationID(invalid) {
			t.Fatal("noncanonical operation ID accepted")
		}
	}
}

// TestProtectedPlanAggregatesRejectGenericSinks freezes nested formatting and JSON privacy.
func TestProtectedPlanAggregatesRejectGenericSinks(t *testing.T) {
	plan := planFixture(nil, 0, 1)
	sql := SQLAuthority{Database: "marker-database", Schema: "marker-schema", SnapshotRole: "marker-reader", StagingRole: "marker-stager", ActivationRole: "marker-activator"}
	digest, err := NewPlanDigest(plan)
	if err != nil {
		t.Fatal("plan fixture rejected")
	}
	candidate := mustCandidate(t, deterministicRows(t))
	defer candidate.Close() //nolint:errcheck // Test cleanup has no recovery.
	prepared := candidate.PreparedEvidence()
	staged := NewStagedEvidence(candidate.Digest())
	formatted := []string{
		fmt.Sprintf("%+v", plan),
		fmt.Sprintf("%+v", struct{ Plan PlanProjection }{Plan: plan}),
		fmt.Sprintf("%+v", plan.Authority),
		fmt.Sprintf("%+v", struct{ Authority AuthorityDescriptor }{Authority: plan.Authority}),
		fmt.Sprintf("%+v", plan.Authority.Endpoints[0]),
		fmt.Sprintf("%+v", plan.Authority.LDAP),
		fmt.Sprintf("%+v", sql),
		fmt.Sprintf("%+v", plan.Intent),
		fmt.Sprintf("%+v", plan.Credentials[0]),
		fmt.Sprintf("%+v", plan.DNS),
		fmt.Sprintf("%+v", struct{ Intent PlanIntent }{Intent: plan.Intent}),
		fmt.Sprintf("%+v", digest),
		fmt.Sprintf("%+v", candidate.Digest()),
		fmt.Sprintf("%+v", prepared),
		fmt.Sprintf("%+v", staged),
	}
	for _, rendered := range formatted {
		if !strings.Contains(rendered, redacted) || strings.Contains(rendered, plan.Intent.Domain) ||
			strings.Contains(rendered, plan.Authority.Endpoints[0].Host) ||
			strings.Contains(rendered, plan.Authority.LDAP.SnapshotPrincipal) || strings.Contains(rendered, plan.OperationID) ||
			strings.Contains(rendered, sql.Database) {
			t.Fatal("protected aggregate reached a formatting sink")
		}
	}
	protected := []any{
		plan,
		struct{ Plan PlanProjection }{Plan: plan},
		plan.Authority,
		struct{ Authority AuthorityDescriptor }{Authority: plan.Authority},
		plan.Authority.Endpoints[0],
		plan.Authority.LDAP,
		sql,
		plan.Intent,
		plan.Credentials[0],
		plan.DNS,
		struct{ Intent PlanIntent }{Intent: plan.Intent},
		digest,
		candidate.Digest(),
		prepared,
		staged,
	}
	for _, value := range protected {
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("protected aggregate reached a JSON sink")
		}
	}
}

// TestPlanProjectionRejectsAmbiguousTransportEvidence freezes fail-closed policy inputs.
func TestPlanProjectionRejectsAmbiguousTransportEvidence(t *testing.T) {
	plan := planFixture(nil, 0, 1)
	zero := [sha256.Size]byte{}
	plan.Authority.ClientCertificateFingerprint = &zero
	if _, err := NewPlanDigest(plan); err == nil {
		t.Fatal("zero client-certificate fingerprint accepted")
	}
	plan = planFixture(nil, 0, 1)
	plan.DNS = DNSPolicy{ResolverClass: resolverClassRecursive, ResolverEndpoints: []string{"224.0.0.1:53"}, ExportTTLSeconds: 300, ProofLifetimeSeconds: 60}
	if _, err := NewPlanDigest(plan); err == nil {
		t.Fatal("multicast resolver endpoint accepted")
	}
	plan = planFixture(nil, 0, 1)
	plan.DNS = DNSPolicy{ResolverClass: resolverClassRecursive, ResolverEndpoints: []string{"resolver.example.test:53", "resolver.example.test:53"}, ExportTTLSeconds: 300, ProofLifetimeSeconds: 60}
	if _, err := NewPlanDigest(plan); err == nil {
		t.Fatal("duplicate resolver endpoint accepted")
	}
	plan = planFixture(nil, 0, 1)
	plan.Credentials[0].HandleID = "Invalid-Handle"
	if _, err := NewPlanDigest(plan); err == nil {
		t.Fatal("noncanonical datasource handle ID accepted")
	}
}

// planFixture constructs one fully typed deterministic LDAP plan.
func planFixture(current *PlanSource, expected, candidate uint64) PlanProjection {
	var trust [32]byte
	trust[0] = 1
	return PlanProjection{
		Backend: BackendLDAP,
		Authority: AuthorityDescriptor{
			AuthorityID:       digestTestID,
			Endpoints:         []AuthorityEndpoint{{Scheme: authoritySchemeLDAPS, Host: testLDAPAuthorityHost, Port: 636, TLSServerName: testLDAPAuthorityHost}},
			LDAP:              &LDAPAuthority{BaseDN: "dc=example,dc=test", SnapshotPrincipal: "snapshot", StagingPrincipal: testStagingPrincipal, ActivationPrincipal: "activation"},
			TrustFingerprints: [][32]byte{trust},
		},
		ExpectedCurrent:     expected,
		Current:             current,
		Intent:              PlanIntent{Version: domainIntentVersionV1, Domain: testDomain, TenantID: testTenant, ProfileUse: profileUseOriginator, Algorithms: []string{algorithmEd25519SHA256}, Rollout: rolloutEnforce, Compatibility: compatibilityStrict},
		ProfileID:           testProfileID,
		Credentials:         []AllocatedCredential{{Algorithm: algorithmEd25519SHA256, HandleID: testHandleEd, Selector: testSelector}},
		CandidateGeneration: candidate,
		DNS:                 DNSPolicy{ResolverClass: resolverClassSystem, ExportTTLSeconds: 300, ProofLifetimeSeconds: 60},
		OperationID:         digestTestID,
	}
}
