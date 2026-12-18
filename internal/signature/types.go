package signature

import (
	"bytes"
	"fmt"
	"io"
	"slices"

	"github.com/croessner/dkim2/internal/combine"
	"github.com/croessner/dkim2/internal/tagvalue"
)

const (
	// HeaderName is the lowercase rawmsg name for DKIM2-Signature fields.
	HeaderName = "dkim2-signature"
	// AlgorithmRSASHA256 is the baseline RSA signature algorithm name.
	AlgorithmRSASHA256 Algorithm = "rsa-sha256"
	// AlgorithmEd25519SHA256 is the baseline Ed25519 signature algorithm name.
	AlgorithmEd25519SHA256 Algorithm = "ed25519-sha256"
	// AlgorithmNISTP384SHA384 identifies ECDSA over SHA-384 on P-384.
	AlgorithmNISTP384SHA384 Algorithm = "nistp384-sha384"
	// AlgorithmMLDSA44 is the Draft-09 Section 3.4 pure ML-DSA-44 signature
	// algorithm name.
	AlgorithmMLDSA44 Algorithm = "mldsa44"
)

// Algorithm identifies one canonical supported or extension signing-algorithm token.
type Algorithm string

// Known reports whether algorithm belongs to the implemented Draft-09
// Section 3 signature vocabulary: rsa-sha256, ed25519-sha256, and mldsa44.
// The Draft-07 composite mldsa44-ed25519-sha512 that Draft-08 removed stays
// an unknown, unsupported algorithm.
func (a Algorithm) Known() bool {
	return a == AlgorithmRSASHA256 || a == AlgorithmEd25519SHA256 || a == AlgorithmNISTP384SHA384 || a == AlgorithmMLDSA44
}

// Signable reports whether this implementation can create signatures with
// the algorithm. Every implemented algorithm is signable.
func (a Algorithm) Signable() bool {
	_, ranked := a.SigningRank()
	return ranked
}

// signingAlgorithmOrder is the single canonical order of signature sets a
// signer emits and of credentials in a signing profile.
var signingAlgorithmOrder = [...]Algorithm{AlgorithmRSASHA256, AlgorithmEd25519SHA256, AlgorithmNISTP384SHA384, AlgorithmMLDSA44}

// SigningAlgorithmOrder returns a detached copy of the canonical signing order:
// rsa-sha256, ed25519-sha256, then mldsa44.
func SigningAlgorithmOrder() []Algorithm { return slices.Clone(signingAlgorithmOrder[:]) }

// SigningRank returns the position of a signable algorithm in the canonical
// signing order.
func (a Algorithm) SigningRank() (int, bool) {
	for rank, algorithm := range signingAlgorithmOrder {
		if a == algorithm {
			return rank, true
		}
	}
	return 0, false
}

// Limits contains fail-closed DKIM2-Signature parser resource settings.
type Limits struct {
	// TagLimits bounds shared DKIM2 tag-list and base64string parsing.
	TagLimits tagvalue.Limits
	// MaxRecipients bounds comma-separated rt= forward paths.
	MaxRecipients int
	// MaxSignatureSets bounds s= selector signatures counted across all groups.
	MaxSignatureSets int
	// MaxFlags bounds comma-separated f= flags.
	MaxFlags int
	// MaxNonceBytes bounds printable ASCII n= values.
	MaxNonceBytes int
	// MaxSignatures bounds DKIM2-Signature fields in one message.
	MaxSignatures int
}

// DefaultLimits returns restrictive DKIM2-Signature parser defaults.
func DefaultLimits() Limits {
	return Limits{
		TagLimits:        tagvalue.DefaultLimits(),
		MaxRecipients:    2000,
		MaxSignatureSets: 16,
		MaxFlags:         32,
		MaxNonceBytes:    64,
		MaxSignatures:    128,
	}
}

// Validate rejects unsafe DKIM2-Signature parser limit values.
func (l Limits) Validate() error {
	hard := DefaultLimits()
	if l.MaxRecipients <= 0 || l.MaxRecipients > hard.MaxRecipients {
		return invalidLimitError("max_recipients", l.MaxRecipients)
	}
	if l.MaxSignatureSets <= 0 || l.MaxSignatureSets > hard.MaxSignatureSets {
		return invalidLimitError("max_signature_sets", l.MaxSignatureSets)
	}
	if l.MaxFlags <= 0 || l.MaxFlags > hard.MaxFlags {
		return invalidLimitError("max_flags", l.MaxFlags)
	}
	if l.MaxNonceBytes <= 0 || l.MaxNonceBytes > hard.MaxNonceBytes {
		return invalidLimitError("max_nonce_bytes", l.MaxNonceBytes)
	}
	if l.MaxSignatures <= 0 || l.MaxSignatures > hard.MaxSignatures {
		return invalidLimitError("max_signatures", l.MaxSignatures)
	}

	return nil
}

// Signature stores one immutable parsed DKIM2-Signature field.
type Signature struct {
	sequence       uint64
	instanceNumber uint64
	timestamp      uint64
	mailFrom       EnvelopePath
	recipients     []EnvelopePath
	nextDomain     string
	hasNextDomain  bool
	domain         string
	signatures     []Set
	setLayout      combine.Layout
	flags          Flags
	nonce          []byte
	hasNonce       bool
	headerIndex    int
}

// String returns a constant secret-safe parsed-signature summary.
func (s Signature) String() string { return "signature.Signature{redacted}" }

// GoString returns the constant secret-safe parsed-signature Go representation.
func (s Signature) GoString() string { return s.String() }

// Format routes every parsed-signature fmt form through the secret-safe summary.
func (s Signature) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, s.String()) }

// Sequence returns the parsed i= DKIM2-Signature sequence number.
func (s Signature) Sequence() uint64 {
	return s.sequence
}

// InstanceNumber returns the parsed m= Message-Instance reference.
func (s Signature) InstanceNumber() uint64 {
	return s.instanceNumber
}

// TimestampSeconds returns the parsed t= Unix timestamp seconds value.
func (s Signature) TimestampSeconds() uint64 {
	return s.timestamp
}

// MailFrom returns the decoded mf= reverse-path container.
func (s Signature) MailFrom() EnvelopePath {
	return s.mailFrom.clone()
}

// Recipients returns immutable copies of decoded rt= forward-path containers.
func (s Signature) Recipients() []EnvelopePath {
	return cloneEnvelopePaths(s.recipients)
}

// NextDomain returns the canonical nd= domain when the next-domain envelope form is present.
func (s Signature) NextDomain() (string, bool) {
	if !s.hasNextDomain {
		return "", false
	}

	return s.nextDomain, true
}

// HasNextDomain reports whether the signature uses the nd= envelope form.
func (s Signature) HasNextDomain() bool {
	return s.hasNextDomain
}

// Domain returns the canonical signing domain from d=.
func (s Signature) Domain() string {
	return s.domain
}

// SignatureSets returns immutable copies of s= selector signatures in field order.
func (s Signature) SignatureSets() []Set {
	return cloneSignatureSets(s.signatures)
}

// SignatureLayout returns the Draft-09 Section 10.9 sig-any/sig-all group
// structure of SignatureSets.
func (s Signature) SignatureLayout() combine.Layout {
	return s.setLayout
}

// Flags returns immutable f= flag data.
func (s Signature) Flags() Flags {
	return s.flags.clone()
}

// Nonce returns the optional printable ASCII n= value when present.
func (s Signature) Nonce() ([]byte, bool) {
	if !s.hasNonce {
		return nil, false
	}

	return bytes.Clone(s.nonce), true
}

// HeaderIndex returns the raw header occurrence index.
func (s Signature) HeaderIndex() int {
	return s.headerIndex
}

// EnvelopePath stores one immutable base64-wrapped SMTP path.
type EnvelopePath struct {
	value     []byte
	container tagvalue.Base64String
}

// String returns a constant secret-safe envelope-path summary.
func (p EnvelopePath) String() string { return "signature.EnvelopePath{redacted}" }

// GoString returns the constant secret-safe envelope-path Go representation.
func (p EnvelopePath) GoString() string { return p.String() }

// Format routes every envelope-path fmt form through the secret-safe summary.
func (p EnvelopePath) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, p.String()) }

// Value returns the decoded parser-owned SMTP path bytes.
func (p EnvelopePath) Value() []byte {
	return bytes.Clone(p.value)
}

// Base64 returns the strict base64string container that carried the path.
func (p EnvelopePath) Base64() tagvalue.Base64String {
	return p.container
}

// clone returns a deep copy of one envelope path.
func (p EnvelopePath) clone() EnvelopePath {
	p.value = bytes.Clone(p.value)

	return p
}

// Set stores one immutable selector:algorithm:signature tuple.
type Set struct {
	selector       string
	rawSelector    string
	algorithm      string
	knownAlgorithm bool
	signature      tagvalue.Base64String
}

// String returns a constant secret-safe signature-set summary.
func (s Set) String() string { return "signature.Set{redacted}" }

// GoString returns the constant secret-safe signature-set Go representation.
func (s Set) GoString() string { return s.String() }

// Format routes every signature-set fmt form through the secret-safe summary.
func (s Set) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, s.String()) }

// Selector returns the canonical selector name for DNS key lookup.
func (s Set) Selector() string {
	return s.selector
}

// Algorithm returns the canonical signature algorithm name.
func (s Set) Algorithm() string {
	return s.algorithm
}

// KnownAlgorithm reports whether the parser knows this algorithm.
func (s Set) KnownAlgorithm() bool {
	return s.knownAlgorithm
}

// Signature returns the strict base64string signature container.
func (s Set) Signature() tagvalue.Base64String {
	return s.signature
}

// clone returns a deep copy of one signature set.
func (s Set) clone() Set {
	return s
}

// cloneEnvelopePaths returns deep copies of decoded envelope paths.
func cloneEnvelopePaths(input []EnvelopePath) []EnvelopePath {
	if len(input) == 0 {
		return nil
	}

	output := slices.Clone(input)
	for i := range output {
		output[i] = output[i].clone()
	}

	return output
}

// cloneSignatureSets returns deep copies of parsed signature sets.
func cloneSignatureSets(input []Set) []Set {
	if len(input) == 0 {
		return nil
	}

	output := slices.Clone(input)
	for i := range output {
		output[i] = output[i].clone()
	}

	return output
}
