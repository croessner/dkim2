# Known Limitations

The first preview is a tested reference candidate, not a final DKIM2 standard,
certification, or universal interoperability claim.

- Draft-09 architecture references, full-chain policy guidance, EAI, IANA,
  and Security Considerations still contain `TBA` text. The implementation
  does not invent normative behavior for those sections.
- Pure ML-DSA-44 (`mldsa44`, Draft-09 Section 3.4) is implemented for
  verification and signing. DNS-03 Section 4.2 defines its key type
  `k=mldsa44` with a raw 1312-octet `p=`. The Draft-07 composite
  `mldsa44-ed25519-sha512` stays unimplemented; see
  [Post-Quantum Algorithms](#post-quantum-algorithms) (`DKIM2-ISSUE-0019`).
- External discovery found runnable parser overlap with MailAuthLens and
  Turscar. It found a tag-case interpretation difference with MailAuthLens.
  Stalwart's observed source revision has no `Cargo.lock`, so no immutable
  transitive build closure can be reproduced. The aggregate evidence is
  `eligible_not_runnable`, not interoperability PASS.
- Runtime comparison covers only explicitly equivalent parser operations and
  reserved synthetic inputs. It does not cover another implementation's full
  signing, verification, recipe, custody, SMTP, replay, daemon, OpenAPI,
  telemetry, or deployment behavior.
- Postfix/Milter qualification is implemented. Exim is
  `unqualified_draft09`; the five source-linked upstream, Debian, and Ubuntu
  rows in the compatibility report are historical Draft-04 evidence. There is
  no current Draft-09 Exim execution claim, universal local-scan binary, or
  Exim container image.
- Outgoing DSN signing requires a dedicated generator capability, a
  `delivery_status` profile and a route ticket. The Postfix-only
  `/v1/dsn/sign` and the opt-in [SwitchPost local generator](../../cmd/dkim2d/README.md#switchpost-local-dsn-generator)
  at `/v1/dsn/switchpost/sign` use separate credentials. SwitchPost must
  attest its own queue-generated reports and meet strict RFC 3464 ordering.
  No SwitchPost MTA implementation or end-to-end deployment is included.
  The originator Milter deliberately tempfails every null
  sender. The dedicated `postfix_dsn` adapter requires the upstream Postfix
  `{postfix_internal_origin}` macro and accepts only EOH-confirmed `bounce`
  with a null outer sender and one recipient. `notify`, `verify`, empty or
  absent values, and non-null double-bounce/postmaster copies remain unchanged.
  A bounce is signed only when a local `delivery_status` profile domain
  relaxed-matches an `rt=` recipient of the returned original (Draft-09
  Section 16.2) and covers the bounce From; bounces of mail sent to remote
  recipients always leave unsigned (`DKIM2-ISSUE-0023`).
  Received-DSN evaluation and Draft-09 Section 16.3 DSN propagation are
  implemented against
  [delivery-status-propagation.md](../specs/implementation/delivery-status-propagation.md)
  through the read-only `delivery_status` projection of `POST /v1/process`,
  the replay-gated `POST /v1/dsn/propagate` and
  `POST /v1/dsn/propagate/commit` routes, and the `dkim2-dsn-propagator`
  adapter. The following limits remain.
- The `ordinary_transit` Milter mode revises unchanged-envelope transit only.
  It observes one SMTP transaction and sends the outgoing envelope as both the
  inherited and the outgoing envelope of `POST /v1/revise`, so a forwarder that
  installs its own local return path, the premise of delivery-status
  propagation, is rejected by that route as a custody discontinuity. Such a
  forwarder must add its signature through a `POST /v1/revise` client that
  presents both envelopes explicitly, as the Postfix propagation qualification
  lane does; the Milter mode is not extended because no Milter callback can
  attest the inherited envelope.
- The complete-fanout batch API requires explicit original and current byte
  evidence from an authorized MTA. It supports 32 actual local/external copies
  and a configurable aggregate of decoded message bytes (256 MiB by default,
  at most 512 MiB with a dedicated batch admission pool), one optional same-control
  intermediate hop per external copy, and copy-only reconstruction recipes.
  These limits can be stricter than an MTA's message size. Ordinary outgoing
  null-sender revision remains unsupported; the separately verified DSN
  propagation path is the available null-sender operation. A batch signature
  result does not prove SMTP delivery, downstream TLS, archiving or queue
  completeness. See [the batch contract](../specs/implementation/batch-revision.md).
- Propagation is refused as `unsupported_chain` when the previous hop is
  itself an `nd=` signature without `mf=`, or when a member of the local hop
  run does not verify. Reconstructing an earlier system's custody scheme is
  out of scope, and the refusal is deliberate rather than an approximation.
- Propagation cannot complete when the previous hop's public key was rotated
  away or revoked between forwarding and the arrival of the notification. The
  previous hop's signature is verified over the reconstructed state, with the
  Draft-09 Section 14.3 window evaluated at the completion signature's `t=`,
  before its `mf=` may become a recipient; without a resolvable key the
  outcome is a permanent refusal, not a best-effort delivery.
- An EAI previous hop with an RFC 6531 UTF-8 local part is propagated to:
  recorded `mf=` paths keep the local part and carry an A-label domain
  (Draft-09 Section 18), and the rebuilt report sets `smtputf8_required`. The
  fact is computed over every rendered byte outside the embedded original's
  body, and
  the adapter fails closed when the re-injection listener does not advertise a
  required `SMTPUTF8` or `8BITMIME` extension.
- Propagation is at-least-once, bounded by the two-phase replay gate. A
  duplicate notification can reach the previous hop in three windows: the
  crash window between the re-injection listener's `250` and the commit; a
  lease that expired while an attempt was still running; and a commit token
  the daemon can no longer resolve, because tokens live in a bounded
  process-local ledger that a daemon restart empties and that evicts entries
  once its capacity is reached. An unresolvable token is answered `409`, is
  deferred by the adapter as `451`, is retried by the MTA, and is re-served
  with a fresh rebuild once the lease expires. Set the MTA's minimum retry
  interval for the LMTP transport above `dsn_propagation.pending_lease` so a
  retry cannot land
  inside a live lease.
- The propagation replay coordinate is the outer notification's own signed
  identity, not the forwarded message it reports on. A hostile destination
  that holds one legitimately forwarded message can mint any number of
  distinct, correctly aligned notifications for it and obtain one propagated
  DSN per notification. The relation is one-to-one, never an amplification,
  and the previous hop verifies every propagated DSN on its own; keying the
  coordinate on the embedded original would let the first notification,
  genuine or forged, suppress every later genuine one, so the outer-identity
  coordinate is the accepted design.
- The local hop run does not absorb an imaginary-hop member that sits below
  an `nd=` member of the same tenant. For the chain "own imaginary hop, own
  `nd=` chain, completion" the run stops at the lowest `nd=` member, the
  propagated DSN is addressed to the own imaginary-hop signature's `mf=`,
  and this system evaluates and propagates it once more from that hop before
  the genuine previous hop receives it. This is an accepted one-hop cost;
  every pass is bounded by its own replay coordinate.
- The Redis replay real-server gate (`make test-redis`) accepts only the exact
  `valkey-server` 9.1.2 binary pinned in `build/ci/toolchain.json`. Nearby
  patch versions are not evidence substitutes. The suite covers standalone,
  Sentinel failover, and cluster topologies plus propagation reservation,
  expired-lease re-serve and commit cases; execute `make test-redis` on the
  selected version when changing that pin. Other Redis 7.0+ and Valkey 7.2+
  servers are supported by contract but carry no repository evidence.
- Redis replay makes no global exactly-once claim. Asynchronous replication,
  Sentinel or cluster failover, restore, and operator deletion can lose a
  remembered record, and an indeterminate write may have committed; see
  `docs/replay-store-redis.md`. The go-redis client keeps the Sentinel
  password as an immutable string for the life of the store.
- Flat-file, LDAP, PostgreSQL, MySQL, and MariaDB signing datasources and the
  Redis-compatible replay store are implemented.
  The offline OpenDKIM migration requires separately managed verified-TLS
  services, explicit mapping, and distinct least-authority principals.
- The online daemon has no key-generation, DNS-mutation, or datasource-write
  surface. Native key generation and onboarding exist only in the protected
  offline `dkim2d datasource domain` workflow. It exports DNS records but does
  not publish them, proves only a fresh configured recursive resolver path,
  makes no authoritative-query or cache-bypass claim, persists no
  runtime-verified state, and performs no automatic candidate deletion. Normal
  scheduled rotation is an offline one-candidate global campaign; retention
  plans and explicit purge applies remain separately authorized, provider-role
  fenced operations. Retained or ambiguous candidates require reconciliation
  rather than implicit cleanup. Rollback republishes
  known-good content under a higher generation, and activation still requires
  external runtime/mailflow smoke evidence. Manual LDAP/SQL key mutation
  remains unsupported. This implementation candidate is pending final review
  and is not a release claim. See the
  [native-domain runbook](../operator/native-domain-onboarding.md).
- Product images are Linux `amd64` and `arm64`; release preparation does not
  publish them or create `latest`, stable, minor, or major aliases.
- The Draft-09 replay identifier is draft-bound inside the replay HMAC frame.
  An in-place upgrade keeps the epoch and secret, but Draft-08 records are not
  consulted: a message first seen under Draft-08 that still verifies under
  Draft-09 can be accepted once more, bounded by the configured retention
  period. Replay state is not backward compatible after a rollback either
  (see the [Draft-09 operator migration](../operator/draft-09-migration.md)).
- A history containing a null body Recipe (`"b":null`) is PERMERROR
  `body_history_unavailable`: such a message is never a Fully Verified DKIM2
  Message, strict policy rejects it, and transit or revision signing refuses
  it. There is no acceptance knob.
- The Authentication-Results comment keeps its closed `(reason=<code>)`
  vocabulary and never carries the selectors that Draft-09 Section 14.6 step
  8 suggests for error text; the per-set selectors are available in the REST
  `SignatureSetResult.selector` and the library `SignatureSetFact`.

- Draft-09 Section 11.1 lets an absent Domain Policy Record authorize every
  subdomain signer for a parent From domain. `dkim2d` follows the draft by
  default; operators who want the Draft-08 downward-only rule set
  `verification.domain_policy.allow_subdomain_from: false`
  (`DKIM2-ISSUE-0025`). The policy lookup adds one TXT query per distinct
  upward From domain and has no dedicated metric.
- The parser keeps accepting FWS after an `rt=` comma, which Draft-09 Section
  2.14 no longer allows, so mail signed by earlier releases still verifies
  (`DKIM2-ISSUE-0024`).

Stable IDs and resolution criteria for draft and interpretation limits are in
[the issue log](draft-issues.md).

## Post-Quantum Algorithms

Draft-09 Section 3.4 replaces the Draft-07 composite with pure ML-DSA-44
(`mldsa44`): FIPS 204 ML-DSA.Sign and ML-DSA.Verify over the complete Section
12.8 input with the context string `DKIM2`, no HashML-DSA. Verifiers MUST
implement it; the implementation verifies and signs it.

- Keys and signatures have exact sizes: a 1312-octet public key (1752 base64
  characters) and a 2420-octet signature (3228 base64 characters). Any other
  key length is `invalid_key`; any other signature length is a malformed
  DKIM2-Signature field.
- DNS-03 Section 4.2 defines `k=mldsa44` with the raw FIPS 204 public key in
  `p=`, the form this implementation and `opendkim-manage-go` already used.
  `rsa-sha512`, `ed25519-sha512`, and the composite, which an earlier DNS
  draft listed and Draft-09 does not define, stay unknown algorithms
  (`DKIM2-ISSUE-0021`, `DKIM2-ISSUE-0022`).
- A key record whose `p=` value omits the trailing `=` characters it needs is
  malformed (DNS-03 Section 2.3, `DKIM2-ISSUE-0027`). Earlier releases
  accepted such records.
- The signer emits a fixed layout: the classical credentials form one
  `sig-all` group and an `mldsa44` credential is a separate `sig-any`
  alternative (`rsa,ed25519 | mldsa44`). A verifier without ML-DSA still
  passes through the classical group, so until the classical group is
  removed ML-DSA-44 adds no forgery resistance. There is no configuration
  for a hybrid `,` layout.
- The FIPS 140-3 Go Cryptographic Module v1.0.0 has no ML-DSA. A binary built
  against it fails closed: `dkim2d serve` and `dkim2d validate` refuse to
  start, library verifier construction fails, and `mldsa44` credentials
  cannot be created.
- `crypto/mldsa` keeps the seed and the expanded private key inside the
  standard library and exposes no mutable storage, so the daemon cannot
  zeroize them; only the PKCS#8 encoding and the decoded seed buffers it owns
  are cleared.
- The Draft-07 composite `mldsa44-ed25519-sha512` is not implemented
  (`DKIM2-ISSUE-0019`, superseded by the baseline). Verification treats it
  like any other unknown algorithm: no key lookup, a PERMERROR intermediate
  in the Section 14.6 combination; a `k=mldsa44-ed25519-sha512` or
  `k=mldsa44-ed25519` DNS record is an unsupported key type; signing
  profiles, credentials, custody keys, and manifest entries that declare it
  fail closed.
