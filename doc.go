// Package dkim2 provides verification and signing for
// draft-ietf-dkim-dkim2-spec-11.
//
// A Verifier requires an injected PublicKeyProvider. VerifyRequest owns cloned
// raw RFC 5322 bytes; those bytes are the sole authority for message and DKIM2
// protocol fields. Bracketed SMTP reverse-path and forward-path bytes are
// separate current-envelope evidence and are never inferred from headers.
// Results and requests expose copies rather than caller-owned mutable storage.
//
// Verify returns exactly PASS, FAIL, PERMERROR, or TEMPERROR. Caller context
// cancellation and API misuse return a zero result with a Go error. Message,
// parser, limit, protocol, key, provider, timestamp, envelope, custody, hash,
// and cryptographic outcomes return a populated result with a nil Go error.
// The precedence is caller/API error, PERMERROR, FAIL, TEMPERROR, then PASS;
// these states do not prescribe local MTA acceptance policy.
//
// EvaluatePolicy applies a separate immutable local policy decision to the
// sealed projection embedded in a library-created VerifyResult. Verification
// state remains authoritative and unchanged. Strict mode is the default;
// permissive and testing modes require explicit options. A continue verdict is
// non-terminal and is neither PASS nor accept. Every successful evaluation
// returns exactly one matching disposition action.
//
// The public verifier authenticates every inherited signature flag on aggregate
// PASS. Draft-07 Section 10.10 removed the donotmodify and donotexplode flags:
// received spellings are inert unknown flags, signing never emits them, and
// policy derives no compliance state from them. Feedback output is bounded
// intent without a destination or route. The retired DNS key-record t= tag
// carries no policy meaning; only the explicitly configured local testing mode
// relaxes a verdict. Pre-target malformed, missing, sequence, or
// limit outcomes remain valid fact-free PERMERROR results for policy
// evaluation. Policy results, findings, actions, and errors contain only bounded
// enums, booleans, counts, and sequence numbers, never message, identity,
// selector, key, provider, or route material.
//
// Provider status is exactly found, missing, invalid, ambiguous, revoked,
// unsupported_key_type, or algorithm_mismatch, and a declared status accompanies
// a nil error. Found results contain a matching *rsa.PublicKey or
// ed25519.PublicKey; accepted public material is cloned before use. Private
// keys, crypto.Signer, open-ended material, mismatched algorithms, and
// inconsistent status/material pairs are not accepted. Provider failures are
// classified only through typed temporary or permanent errors, never error
// text. An error matching the active caller context remains Go control flow.
// Missing, invalid, ambiguous, revoked, unsupported, mismatch, typed permanent,
// and contract failures produce structured PERMERROR results. Typed temporary
// failure produces TEMPERROR only without a higher-priority fact. A
// provider-owned deadline while the caller context is live is temporary only
// when explicitly typed temporary; otherwise it is a provider contract error.
//
// NewDNSPublicKeyProvider constructs the DNS-backed provider for the tested
// draft-ietf-dkim-dkim2-dns-04 behavior baseline. The move from DNS-02 made
// key-record parsing stricter: a p= value must carry its terminal Base64
// padding. The provider derives an absolute
// <selector>._domainkey.<signing-domain>. owner from signed values, so transports
// and callers must treat that name as sensitive diagnostic data. TXTTransport
// returns already-concatenated bytes for one TXT resource record while retaining
// the RR count. More than one RR is fail-closed ambiguous; records are never
// selected or concatenated across RR boundaries. NetTXTTransport maps each
// net.Resolver string to one RR and supplies zero TTL, so it cannot populate the
// provider cache. TTL-aware injected transports may enable bounded positive,
// authoritative-negative, and stable-error caching.
//
// Draft-11 Sections 7.1 item 3 and 11.1 also make a From header field
// Authentic when d= is a subdomain of the From domain, unless the From domain
// publishes a Section 3.8 Domain Policy Record with f=strict at
// _domainkey.<domain>. NewVerifier and NewSigner therefore require an explicit
// choice: a key provider that also implements DomainPolicyProvider (as
// DNSPublicKeyProvider does through the same resolver, cache, and limits),
// WithDomainPolicyProvider / WithSignerDomainPolicyProvider, or the
// documented downward-only WithoutSubdomainFromAuthorization /
// WithoutSignerSubdomainFromAuthorization. Policy records are queried only
// after every signature proof passed. Signers themselves choose d= downward
// only and never query a Domain Policy Record.
//
// DNS key records use PKCS#1 RSAPublicKey DER for RSA, exactly 32 raw bytes
// for Ed25519, a 97-byte uncompressed point for P-384, and exactly the 1312-octet raw FIPS 204 public key for the
// Draft-11 Section 3.5 post-quantum mldsa44 algorithm, which DNS-04 Section
// 4.2 defines as the k=mldsa44 key type. The Draft-07
// mldsa44-ed25519-sha512 composite is no longer defined: such signature sets
// are ignored as unsupported algorithms and k=mldsa44-ed25519-sha512 records
// are unsupported key types, exactly like any other unknown token. Empty p= is
// revoked. Non-empty p= must carry the terminal Base64 padding and the
// canonical zero pad bits that DNS-04 Section 2.3 requires; a value that
// omits needed "=" characters is a malformed record. The parser recognizes
// lowercase k= as the DNS-04 grammar requires. The active DKIM2
// signature grammar exposes no q= option; DNS TXT is the only lookup binding.
// DNS-04 Section 4 deprecates the h=, n=, s=, and t= tags and DKIM2 ignores
// them: t= is validated only by the generic tag-list rules, so DNS key
// records never yield testing or strict-identity semantics. DNSSECStatus is bounded
// transport diagnostic metadata and never changes key acceptance, cache
// lifetime, or verification facts.
//
// DNSProviderConfig bounds cache capacity, TTL classes, transport concurrency,
// coalesced waiters, and lookup duration. Non-final canceled waiters leave a
// shared lookup independently. The final canceled waiter cancels the transport
// context and remains cleanup owner until the context-compliant transport
// returns. A deliberately context-ignoring injected transport can therefore
// hold that final caller and its single bounded flight slot; no helper goroutine
// is created to pretend arbitrary Go code can be forcibly canceled.
//
// Aggregate PASS reports scope=chain, authenticated content coverage as complete
// or partial only for explicit unavailable-body history, and historical
// signatures as complete. Non-PASS results retain scope=current and do not claim
// historical coverage. The verifier reconstructs bounded Message-Instance
// history and verifies every inherited signature after current PASS. Custody structure is
// reported separately as not_evaluated, not_present, nd_links_evaluated, or
// terminal_nd_requires_oob. Pre-extraction parser or early-limit uncertainty is
// not_evaluated, never not_present; not_present is reported only after
// successful extraction establishes absence. Structural link evaluation is not
// historical content or signature verification. A terminal current nd=
// requires unmodeled out-of-band trust and therefore returns PERMERROR.
//
// NewSigner exposes exactly three request paths. SignOriginator creates the
// initial Message-Instance and DKIM2-Signature. SignExisting consumes only a
// capability issued by VerifyForRevision and derives hash-unchanged forwarding
// or revision from the Section 12.1 digest gate; callers cannot select the role.
// SignNextDomain consumes the same sealed revision evidence plus a fresh,
// single-use published-next-domain capability and emits one terminal nd=
// signature. All paths snapshot the raw message plus the independently observed
// exact outgoing SMTP reverse path and ordered forward paths. Signing requires
// that envelope observation to equal the authority-issued exact-copy route
// ticket; it is never inferred from the ticket. All paths also require the
// closed final_network_form_pre_dot_stuffing transport declaration. Signing
// profiles contain public verification material and opaque private-key handles;
// injected private signers receive only one closed algorithm and native SHA-256
// digest.
//
// Fanout planning binds raw pre-sign bytes, envelope paths, disclosure class,
// route scope, purpose, and revision capability before signing. Signing limits
// may narrow but never widen the protocol, recipe, verification, route, crypto,
// and callback owners' hard ceilings. Every successful message is inserted,
// reparsed, custody-checked, and cryptographically self-verified before its
// reservation commits to unrestricted completion or the exact
// restricted-release state.
//
// Internal datasource providers resolve exact immutable signing profiles and
// administrative policies without becoming protocol authorities. The
// datasource/signingprofile package is the only bridge to the signing domain:
// it validates same-snapshot results and maps provider-neutral key-handle IDs
// through an immutable registry to existing inert PrivateKeyHandle values.
// Datasource success never replaces the fresh DNS publication check, signing
// validation, route authorization, or private signer callback. The confined
// flat-file provider owns a duplicated directory descriptor, strictly decodes
// bounded versioned JSON, publishes complete snapshots atomically, and stops
// serving after a failed reload until explicit recovery.
//
// Verifier.EvaluateReceivedDSN exposes the read-only Draft-11 Section 16.4
// evaluation of an inbound DKIM2-signed delivery-status notification after the
// caller verified the outer message as an ordinary message with the same
// verifier. It takes the exact outer bytes, the observed null reverse path and
// single forward path, and an optional tenant-bound LocalAuthority, and proves
// in order RFC 6522 and strict generic RFC 3464 structure, embedded-original
// verification through the dedicated embedded verifiers, local-hop identity,
// outer-signer alignment, recipient linkage, failure class, and the previous
// hop. The completion signature's Section 10.4 window is evaluated at the outer
// DSN's highest-signature t= instead of the clock, because a DSN may
// legitimately arrive long after the forwarding it reports on. "Local" is
// datasource authority over the completion signature's d=, never an address
// in mf=; a verified foreign signer naming a local address is not_local. The
// local hop is a run: the completion signature plus every Section 12.3 nd= or
// same-tenant imaginary-hop member below it, each verified cryptographically;
// a non-verifying member or an nd= previous hop is an unsupported chain. The
// result is the closed delivery_status projection with bounded sequence facts
// and no content; it can never authorize signing. Without an authority the
// local hop and propagation are not evaluated. WithReceivedDSNEvaluation
// attaches the evaluation to EvaluatePolicy or EvaluateAuthenticationPolicy,
// which record the received-DSN mapping-table row as one finding on the single
// PolicyDecision: reject, tempfail, and continue rows replace the outer
// verdict, accept rows keep it, and an outer verification or final replay
// state other than PASS keeps the outer policy unchanged.
//
// Signer.RebuildDSNForPropagation and Signer.SignPropagatedDSN implement
// Draft-11 Section 16.3 propagation of a received DSN to the previous hop.
// The signer re-runs the received-DSN evaluation on the exact request bytes
// with the mandatory tenant-bound LocalAuthority, and only an eligible
// evaluation is rebuilt: the local hop run's DKIM2-Signature fields and every
// Message-Instance above the previous hop's instance are removed by tag value,
// every Section 4 hash-excluded field above the previous hop signature is
// removed as fixed local policy, the run is descended through the
// authenticated recipes with every intermediate state re-proven, and the
// previous hop signature is verified over the reconstructed state with its
// Section 10.4 window evaluated at the completion signature's t=. Body
// evidence that was unavailable at any point degrades the embedded part to
// text/rfc822-headers. The rebuilt header block keeps the pruned wire order
// for every name the run's recipes did not rewrite, custody is validated over
// the whole chain below and including the previous hop, and a previous hop
// mf= or rt= carrying an obsolete source route is not reconstructable. The
// fresh report carries a fixed English human part
// with Content-Language en, Reporting-MTA, an optional verbatim
// Original-Envelope-Id, one recipient group naming the previous hop's single
// rt= path with Action failed and the 4.X.Y or 5.X.Y status of the
// propagation group or 5.0.0, and no destination-specific field. The signing
// domain is the canonical d= of the removed completion signature; the route
// purpose delivery_status_propagation, disclosure single, class external,
// binds the null reverse path to the authenticated previous mf=, and the
// signed DSN carries exactly one Message-Instance m=1 and one DKIM2-Signature
// i=1 with mf=<> and rt= equal to that address. PropagatedDSN reports
// SMTPUTF8Required when any header field of the DSN carries a non-ASCII byte
// and EightBitMIMERequired when only the embedded body does. Not
// reconstructable, null previous sender, unsupported chain, terminal origin,
// non-failure, and ineligible states never produce output. ReplayDeriver.DerivePropagation
// derives the propagation replay coordinate under a distinct
// domain-separation frame, and ReplayPropagationStore reserves it with a
// lease and commits it in two phases.
//
// SigningResult is a closed sum. Only UnrestrictedSignedMessage has Bytes.
// OutOfBandAcceptanceSignedMessage deliberately has no generic byte, marshal,
// text, or release surface. Its type-specific release method atomically
// consumes the same ticket lineage only after proving the exact sealed OOB
// receiver, envelope, and route. A
// terminal next-domain result remains OOB-restricted until that release or a
// later authorized ordinary completion. Once an adapter legitimately receives
// released bytes, it can still duplicate or misroute them; the library does not
// claim replay prevention outside the bound release arrangement.
//
// Supported PASS plus an unknown algorithm may pass; unknown-only coverage is
// PERMERROR, and a supported signature or current hash mismatch prevents PASS
// according to the precedence above. Callers should inspect typed state,
// ReasonCode, CheckClass, and SignatureSetFact values rather than parse text.
//
// Defaults and hard maxima are 128 MiB raw message bytes, 2,000 current
// recipients, 16 Message-Instance hash sets, 16 signature sets, 128 retained
// check facts, and 16 retained signature facts. Options may narrow but never
// widen these limits. Timestamp policy permits five minutes of future skew as
// local verification policy, not a draft requirement, and enforces a
// non-disableable 14-day maximum age.
//
// MAIL FROM comparison uses bracketed paths, ASCII-only domain lowercasing,
// case-sensitive local parts, and <> matching only <>. Every current recipient
// must occur in signed rt=; signed extras and order differences are allowed.
// Signing-domain d= uses relaxed right-label alignment against the signed MAIL
// FROM domain and is distinct from exact envelope-path comparison.
package dkim2
