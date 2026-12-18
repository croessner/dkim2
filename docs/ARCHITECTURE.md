# DKIM2 Reference Implementation Architecture

## Document Control

| Field | Value |
| --- | --- |
| Document ID | DKIM2-ARCH-0001 |
| Title | DKIM2 Reference Implementation Architecture |
| Version | 0.1.0-draft |
| Status | Living implementation baseline |
| Date | 2026-08-25 |
| Owner | Christian Roessner / Codex |
| Language | English |
| Classification | Public living design document |
| Baseline specification | `draft-ietf-dkim-dkim2-spec-11`, dated 2026-11-01 |
| Related specification | `draft-ietf-dkim-dkim2-dns-04`, dated 2026-11-02 |
| Baseline status check | IETF archive sources checked 2026-11-20. Message baseline: `draft-ietf-dkim-dkim2-spec-11`; DNS baseline: `draft-ietf-dkim-dkim2-dns-04`. See `docs/specs/companion-conformance.md` for companion coverage and reporting exceptions. |
| Change control | While this document is still `0.1.0-draft`, startup decisions may be added without a version bump; after the first committed planning baseline, material architecture changes require a revision-history entry and may require a new version |
| Supersedes | None |
| Next planned revision | When the DKIM2 draft or a material architecture decision changes |

## Revision History

| Version | Date | Author | Notes |
| --- | --- | --- | --- |
| 0.1.0-draft | 2026-06-24 | Christian Roessner / Codex | Initial architecture baseline. Version intentionally remains at 0.1.0 while early project decisions are still being settled. |
| 0.1.0-draft | 2026-07-03 | Christian Roessner / Codex | Recalibrated implementation estimates after measured M1 through M4 prompt-pack execution. |
| 0.1.0-draft | 2026-07-10 | Christian Roessner / Codex | Advanced the implementation baseline to the current DKIM2 working-group draft `-04`; durable specs, versioned vectors, and protocol behavior must migrate together. |
| 0.1.0-draft | 2026-07-13 | Christian Roessner / Codex | Recorded M8 recipe-application completion: strict decoded-JSON parsing, bounded immutable reconstruction, post-current-PASS historical content hash validation, versioned golden/fuzz evidence, and unchanged public historical signature/policy non-evaluation. Exact total effort remains unavailable because several prompt start timestamps were not retained. |
| 0.1.0-draft | 2026-07-13 | Christian Roessner / Codex | Specified M9 recipe generation as a deterministic bounded inverse operation: canonical-owned header relevance, exact unfolded/header and framed-body semantics, explicit body-unavailable policy, compact decoded JSON, and internal M8 parse/apply proof. Message-Instance formatting and hash-gated signing remain M10 ownership. |
| 0.1.0-draft | 2026-07-13 | Christian Roessner / Codex | Completed M9 inverse recipe generation with deterministic non-minimal planning, explicit disclosure and body-unavailable policies, compact decoded JSON, strict parse/apply/self-proof, draft-versioned golden/fuzz evidence, abuse/race/privacy/dependency coverage, and unchanged M10 ownership of revision hash gating, Message-Instance formatting, and signing. |
| 0.1.0-draft | 2026-07-23 | Christian Roessner / Codex | Completed signing and revision support: sealed all-hop revision evidence, exact hash-gated roles, deterministic Message-Instance and DKIM2-Signature generation, opaque RSA/Ed25519 signing, shared custody validation, authority-bound fanout and restricted release, next-domain creation/continuation/completion, public facade integration, and draft-04 vectors/fuzz/privacy/race evidence. |
| 0.1.0-draft | 2026-07-24 | Christian Roessner / Codex | Completed storage-neutral datasource contracts, immutable memory and confined flat-file providers, the exact opaque-handle signing bridge, LDAP/SQL design mappings, and provider parity/fuzz/race/privacy/dependency evidence. Replay storage remains M12. Recorded the DNS draft rename without silently rebasing behavior or vectors. |
| 0.1.0-draft | 2026-07-24 | Christian Roessner / Codex | Specified M12 replay architecture: exact sealed replay inputs, success-only checks with typed failures and separate state, memory and explicit disabled providers, a millisecond-exact Valkey `SET NX PX` backend, and directly addressed standalone-primary authority. This records the specification baseline, not implementation completion. |
| 0.1.0-draft | 2026-07-24 | Christian Roessner / Codex | Completed M12 replay storage: storage-neutral replay contracts, versioned framed HMAC-SHA256 identities, bounded memory and explicit disabled providers, exact Valkey `SET NX PX` behavior, fail-closed indeterminate mutation handling, standalone-primary authority, and parity/fuzz/race/privacy/integration evidence. |
| 0.1.0-draft | 2026-07-26 | Christian Roessner / Codex | Specified the initial `dkim2ctl` generated-client, fixture, smoke, negative-contract, stable-output, and bounded diagnostic contract. This records the M14 implementation baseline, not implementation completion. |
| 0.1.0-draft | 2026-07-26 | Christian Roessner / Codex | Implemented the local-only `dkim2ctl` generated-client runtime, strict draft-versioned fixture runner, stable JSON Lines, protected capability ownership, generated smoke and process calls, closed negative-contract mutations, and adversarial test evidence. |
| 0.1.0-draft | 2026-07-26 | Christian Roessner / Codex | Planned the central daemon observability specification: secret-safe structured logging, explicit bounded debug modules, an instance-owned OpenTelemetry runtime, a process-local Prometheus registry and metrics endpoint, and strict low-cardinality attribute and label allowlists. This records the specification baseline, not implementation completion. |
| 0.1.0-draft | 2026-07-26 | Christian Roessner / Codex | Completed the daemon observability foundation with validated injected library events, bounded structured logging, instance-owned OpenTelemetry export, process-local low-cardinality Prometheus metrics, an untraced `GET /metrics` route, protected tracing CA ownership, adversarial tests, and independent review hardening. |
| 0.1.0-draft | 2026-07-26 | Christian Roessner / Codex | Planned the production Milter adapter specification: bounded Milter-v6 message reconstruction, generated daemon sign/revise/process clients, datasource-backed private signing, closed prevalidated action plans, Authentication-Results policy, deterministic failure mapping, Unix-socket lifecycle, and adversarial MTA protocol-peer evidence. This records the specification baseline, not implementation completion. |
| 0.1.0-draft | 2026-07-27 | Christian Roessner / Codex | Planned the separate Exim adapter specification: a source-linked version-probed C `local_scan()` module, bounded Unix IPC to a Go adapter service, generated daemon clients, persistent incoming revision evidence, full-message `transport_filter` rewriting, closed hook-specific failure policy, and required upstream/Debian/Ubuntu compatibility evidence. This records the specification baseline, not implementation completion. |
| 0.1.0-draft | 2026-07-27 | Christian Roessner / Codex | Planned the versioned conformance suite: digest-bound positive, negative, replay, OpenAPI, and Milter vectors; deterministic CI reporting; and a real Postfix Docker qualification for SMTP and local submission. Live Exim evidence remains explicitly deferred to M17 while an adapter-neutral future fixture/result schema is frozen. |
| 0.1.0-draft | 2026-07-28 | Christian Roessner / Codex | Planned the repository-wide security-hardening specification: a closed first-party fuzz inventory, composable resource-limit audit, recipe-bomb and provider abuse campaigns, OpenAPI and Milter hostile-peer fixtures, whole-product telemetry privacy review, repeated race evidence, vulnerability gates, and unchanged-snapshot proof. Exim hardening and live evidence remain explicitly deferred with M17. |
| 0.1.0-draft | 2026-07-28 | Christian Roessner / Codex | Implemented repository-wide security hardening with a drift-checked first-party fuzz and resource-proof inventory, closed race and vulnerability runners, deterministic snapshot-bound reports, CI gates, privacy-preserving diagnostics, and repeated portable, Valkey, real Postfix, and full-conformance evidence. Exim remains explicitly deferred with M17. |
| 0.1.0-draft | 2026-07-28 | Christian Roessner / Codex | Reserved the RNS LDAP subtree `1.3.6.1.4.1.31612.1.7` for DKIM2, defined stable attribute and object-class allocations, recorded the secret-safe live OpenDKIM migration baseline, and specified a fail-closed out-of-process bootstrap into immutable DKIM2 generations and opaque signing handles. Executable LDAP/SQL providers and migration tooling remain M22. |
| 0.1.0-draft | 2026-07-28 | Christian Roessner / Codex | Specified production packaging and operator delivery: reproducible Go 1.26 multi-stage images for the daemon, Milter adapter, and generated client; digest-pinned hardened runtime inputs; multi-architecture, SBOM, provenance, and vulnerability gates; and a protected, no-host-exposure-by-default Postfix Compose deployment with explicit upgrade and rollback ownership. Exim remains incomplete under M17, and executable LDAP/SQL providers and migration remain M22. |
| 0.1.0-draft | 2026-07-29 | Christian Roessner / Codex | Specified interoperability and reference-candidate closeout: reproducible external-implementation discovery and comparison or explicit evidence-backed unavailability, a bidirectionally complete Draft-04 issue log, generated-contract and exported-reference review, scoped `v0.1.0-rc.1` preparation without publication, and one candidate-bound report that preserves normative, interpretation, policy, OpenAPI, adapter, and external-evidence claim separation. Exim remains deferred to M17 and executable LDAP/SQL providers plus migration remain M22. |
| 0.1.0-draft | 2026-07-30 | Christian Roessner / Codex | Implemented the original M22 LDAP/PostgreSQL delivery with generation-matched protected signer registries; the 2026-08-01 native-v2 custody revision below supersedes that local-registry design while retaining its serialized readiness, provider parity, and offline OpenDKIM publication authorities. |
| 0.1.0-draft | 2026-07-30 | Christian Roessner / Codex | Implemented the M17 Exim adapter candidate: source-linked and version-probed `local_scan()`, bounded same-UID IPC, daemon-backed sign/revise transport filters, authenticated evidence, protected configuration, packaging validators, and a strict five-row upstream/Debian/Ubuntu qualification runner. Release compatibility remains gated on final unchanged-candidate matrix evidence; the RC remains unpublished and Draft-04 limitations are unchanged. |
| 0.1.0-draft | 2026-07-30 | Christian Roessner / Codex | Added fail-closed multi-domain originator routing in the Milter: one static tenant may derive an exact canonical ASCII signing domain from the validated SMTP reverse-path, while null senders, literals, SMTPUTF8 domains, transit use, and every fallback remain rejected. |
| 0.1.0-draft | 2026-07-31 | Christian Roessner / Codex | Qualified the M17 Exim adapter on Linux across all five authenticated upstream, Debian, and Ubuntu rows with 43 passing cases per row and a passing fail-closed privacy scan. Replaced the historical portable deferral with a Linux-only conformance producer: portable reports record not applicable, while full reports require explicit verified evidence imported under current manifest, base-revision, candidate-snapshot, and verifier bindings. |
| 0.1.0-draft | 2026-07-31 | Christian Roessner / Codex | Integrated production corrections for the Postfix Milter and legacy migration: idempotent pre-MAIL abort/HELO restart, exact legacy selector lookup with a separate DKIM2 target selector, bounded inactive-wildcard history, canonical RSA PKCS#1-to-PKCS#8 import, and retained verified-TLS trust bytes across datasource reload cleanup. |
| 0.1.0-draft | 2026-07-31 | Christian Roessner / Codex | Separated inbound DKIM2 applicability from verification: messages with neither protocol field family make no DNS call and return a bodyless non-terminal process result, while partial or malformed claims retain strict four-state verification and policy handling. |
| 0.1.0-draft | 2026-07-31 | Christian Roessner / Codex | Separated originator applicability from signing results: unsupported reverse-path domain evidence and authoritative absent or inactive exact profiles continue without mutation, while datasource ambiguity, unavailability, malformed active data, and signing failures remain fail-closed. |
| 0.1.0-draft | 2026-08-01 | Christian Roessner / Codex | Deferred null-reverse-path DSN signing: the originator Milter tempfails before daemon I/O until an executable trusted gate authenticates RFC 6522 structure, Draft-04 Section 12.1 embedded verification, and Section 12.1.2 alignment evidence. |
| 0.1.0-draft | 2026-08-01 | Christian Roessner / Codex | Moved LDAP and PostgreSQL signing-key custody into immutable `dkim2-datasource-v2` generations, preserving opaque handles and in-memory signing while removing network-backend local manifests and REST key surfaces. |
| 0.1.0-draft | 2026-08-01 | Christian Roessner / Codex | Added daemon-owned MySQL 8.4 and MariaDB 10.11 datasource support through one typed verified-TLS adapter, a shared SQL snapshot core, immutable InnoDB generations, transactionally fenced offline publication, and digest-pinned parity evidence for both server families. |
| 0.1.0-draft | 2026-08-01 | Christian Roessner / Codex | Reconciled the operator documentation with native v2 custody: completed the 18-attribute/six-class LDAP allocation, marked M22 implemented across LDAP and three SQL server families, added parser-checked configuration examples, and made installation, grants, rotation, backup, and legacy isolation one navigable operator contract. |
| 0.1.0-draft | 2026-08-01 | Christian Roessner / Codex | Extended the existing OTLP/HTTP exporter to canonical remote HTTPS collectors while retaining generation-protected trust roots, URL-derived certificate identity, exact TLS 1.3, proxy/redirect/environment rejection, bounded export behavior, and the independent loopback-only daemon listener. |
| 0.1.0-draft | 2026-08-02 | Christian Roessner / Codex | Planned M23 native domain onboarding as an offline privileged `dkim2d datasource domain` workflow with full-generation cloning, native RSA/Ed25519 generation, protected resumable journals, export-only DNS integration, fresh resolver-path DNS/SPKI proof, and digest-bound forward activation across LDAP, PostgreSQL, MySQL, and MariaDB. This records the implementation baseline, not completion. |
| 0.1.0-draft | 2026-08-02 | Christian Roessner / Codex | Corrected the M23 pre-plan recovery boundary: a protected internal planning receipt containing the generated operation identity and expected administration revision is synced before any backend claim, atomically promotes to the full `planned` journal, and supports exact observe/release recovery without adding a public lifecycle state. |
| 0.1.0-draft | 2026-08-03 | Christian Roessner / Codex | Implemented the M23 offline native-domain onboarding candidate across LDAP, PostgreSQL, MySQL, and MariaDB with v3 metadata, receipt-before-Claim recovery, deterministic DNS export, fresh recursive proof, exact stage/readback/activation fences, bounded reports, and disposable four-backend runtime-signing evidence. Independent final closeout review and release authorization remain separate. |
| 0.1.0-draft | 2026-08-04 | Christian Roessner / Codex | Historically introduced M24 external-vector-corpus intake; the corpus and its local checker were removed on 2026-08-12 after review found that checkout-time CRLF conversion, rather than Git blob identity, made the parser-refusal fixtures pass. |
| 0.1.0-draft | 2026-08-12 | Christian Roessner / Codex | Removed the retained Turscar Draft-02 fixture corpus, its parser-refusal test, and its conformance gates. Git blob bytes did not match the manifest identities, so the repository no longer claims immutable or executable evidence from that corpus. Runnable Turscar interoperability discovery remains a separate M21 activity. |
| 0.1.0-draft | 2026-08-04 | Christian Roessner / Codex | Completed M25 outgoing delivery-status signing: byte-preserving RFC 6522 framing, Draft-04 Section 12.1 embedded verification, Section 12.1.2 exact local alignment, a dedicated `delivery_status` datasource use and route ticket, separate protected daemon capability and OpenAPI/generated-client workflow. Ordinary sign/revise paths reject `<>`; the Milter-specific null-sender deferral remains explicit. |
| 0.1.0-draft | 2026-08-06 | Christian Roessner / Codex | Selected the standard-library-only public `admincontract` package and its synthetic golden vectors as the versioned cross-repository owner boundary for global rotation campaigns, retention, purge plans, and compact audit commitments. Concrete providers and protected state remain daemon-owned. |
| 0.1.0-draft | 2026-08-08 | Christian Roessner / Codex | Implemented the offline global datasource rotation candidate: one frozen complete higher generation per normal campaign, bounded DNS proof batches, explicit emergency separation, four-role retention/purge fences with compact receipts, and finite large-installation limits. Disposable four-provider service evidence, fresh review, and release authority remain separate. |
| 0.1.0-draft | 2026-08-20 | Christian Roessner / Codex | Replaced the superseded Postfix full-envelope DSN handoff with the then-local bounce-only origin enum (superseded by upstream provenance on 2026-09-16). Embedded DSN verification omits only unavailable current-envelope observation while preserving cryptography, hashes, timestamp, custody, outer-recipient binding, and authenticated-domain authorization. |
| 0.1.0-draft | 2026-08-20 | Christian Roessner / Codex | Removed caller/static domain preselection from the Postfix DSN path. One tenant-only adapter now authorizes the route with the Postfix origin enum; the daemon verifies embedded evidence, derives canonical highest `d=`, and only then resolves the exact `delivery_status` policy, enabling fail-closed multi-domain operation without circular trust. |
| 0.1.0-draft | 2026-08-21 | Christian Roessner / Codex | Preserved daemon-owned inbound `Authentication-Results` reporting for delivery-neutral `testing` policy: applicable `continue` responses may carry the same single bounded report action as `accept`, while unsigned, rejecting, temporary, and non-inbound outcomes retain their existing mutation restrictions. |
| 0.1.0-draft | 2026-08-25 | Christian Roessner / Codex | Advanced the message baseline to Draft-06. The migration authority adds SHA-512 Message-Instance verification, the revised unsigned-header set, lowercase Recipe keys, selector and per-algorithm signature cardinality, unchanged-state Message-Instances, typed diagnostics, a drain-only replay epoch rotation, generated-contract parity, and explicit `unqualified_draft06` Exim status until fresh Linux qualification evidence exists. The DNS companion remains `draft-chuang-dkim2-dns-04`. |
| 0.1.0-draft | 2026-08-30 | Christian Roessner / Codex | Added an explicit TLS-1.3-only private-container-network listener for authenticated local adapters, backed by generation-confined internal-PKI certificate, key, and CA material; loopback remains the default and plaintext remote exposure remains unsupported. |
| 0.1.0-draft | 2026-09-04 | Christian Roessner / Claude | Planned M26 received delivery-status evaluation and Draft-06 Section 12.1.1 DSN propagation: a read-only `delivery_status` projection inside `/v1/process` with datasource-defined locality, a Section 12.1.1 rebuild that removes the complete local hop run across `nd=` and imaginary hops, re-proves the previous state, and verifies the previous hop's signature before its `mf=` becomes a recipient, a separate replay-gated `/v1/dsn/propagate` route whose signing authority is the removed completion signature's domain, and an MTA-neutral LMTP-to-SMTP propagation adapter that needs no MTA patch. This records the implementation baseline, not completion. |
| 0.1.0-draft | 2026-09-14 | Christian Roessner / Codex | Migrated DNS identifiers and vectors to WG DNS-00 after byte-identical normative-body comparison; adopted the bounded Authentication-Results profile and explicit BCP coverage/exception matrix in `docs/specs/companion-conformance.md`. |

| 0.1.0-draft | 2026-09-16 | Christian Roessner / Codex | Adopted upstream `{postfix_internal_origin}` with transaction-scoped EOH proof, bounce/null-sender selection, and unchanged notify/verify/non-null bounce messages; removed downstream macro compatibility. |
| 0.1.0-draft | 2026-09-26 | Christian Roessner / Claude | Separated an embedded DSN original without any DKIM2-Signature field (closed stage `embedded_unsigned`) from failed embedded verification and added the explicit, default-`reject` daemon compatibility policy `signing.policy.delivery_status.unsigned_original`. Under `continue`, `POST /v1/dsn/sign` answers bodyless 204 and the `postfix_dsn` adapter delivers the RFC 3464 report unsigned and unchanged; Section 12 covers only DKIM2-signed originals, and any original carrying a DKIM2-Signature is never relaxed. |
| 0.1.0-draft | 2026-10-02 | Christian Roessner / Claude | Added the explicit, default-`reject` trusted-route opt-in for originator signing of a null reverse path: Milter `signing.null_sender: header_from`, daemon `signing.policy.originator.null_sender: header_from`, and the `null_sender` declaration on `POST /v1/sign`. The signing domain is the canonical domain of the single RFC 5322 From mailbox, checked by the adapter, the daemon mapper, and the library, and the signature carries `mf=<>` (Draft-06 Sections 8.5 and 8.8). Trust comes from the MTA listener; the opt-in must never be enabled on an inbound or MX-facing Milter. `/v1/revise` and batch revision still refuse a null reverse path. |
| 0.1.0-draft | 2026-10-02 | Christian Roessner / Claude | Kept delivery-status notifications off the header_from originator path: a null-sender message carrying `DKIM2-Signature` or `Message-Instance`, or a top-level `multipart/report; report-type=delivery-status` (or an undecidable Content-Type), is not applicable in the Milter (continue unchanged, closed `null_sender_skip` reason logged and counted) and refused by the daemon and the library, so DSNs keep their Section 12 outcome on egress listeners shared with auto-replies. The Milter and DSN propagator now subscribe to termination signals before startup. |
| 0.1.0-draft | 2026-10-02 | Christian Roessner / Claude | Made SMTP-sized complete-fanout revision configurable: `server.working_set_bytes` (default 8 GiB) bounds every admission permit, and `server.batch_revision.max_aggregate_message_bytes` (default shared sizing, at most 512 MiB) with `server.batch_revision.max_in_flight` gives `/v1/revise/batch` a dedicated working-set sizing and admission pool proven jointly with the shared pool. The capability route now advertises the enforced aggregate and request bounds instead of fixed constants, and the DSN propagator's call deadline accepts up to 180 seconds. |
| 0.1.0-draft | 2026-10-20 | Christian Roessner / Claude | Advanced the message baseline to `draft-ietf-dkim-dkim2-spec-07` and the DNS companion to `draft-ietf-dkim-dkim2-dns-01`. Draft identifiers, generated contracts, versioned vectors, and section citations move together; behavior changes follow the work packages in `docs/specs/draft-07-migration-disposition.md`. |
| 0.1.0-draft | 2026-10-21 | Christian Roessner / Claude | Added the optional daemon-owned `signing.policy.delivery_status.reporting_domain`: Draft-07 Section 12.4 requires the From of an MTA-generated DSN (`MAILER-DAEMON@$myhostname`) to be Authentic for its signing domain, so the Postfix DSN route can sign under the reporting MTA domain instead of the embedded `d=`. Embedded verification, RFC 3464 linkage, and outer-recipient/`mf=` binding are unchanged and still precede datasource access; the identity is operator configuration only, absent by default, canonical-only, and refused with a disabled signer. |
| 0.1.0-draft | 2026-10-21 | Christian Roessner / Claude | Restored the projected fold points of added header fields in the Milter and Exim adapters through the shared `headerfold` package: every TAB after the first value octet becomes LF+TAB, and a field with a physical line over 998 octets fails validation. A composite-algorithm `DKIM2-Signature` was otherwise queued as one multi-kilobyte line, so DSNs returning it failed MIME parsing and SMTP output broke it. |
| 0.1.0-draft | 2026-10-26 | Christian Roessner / Claude | Removed the post-quantum `mldsa44-ed25519-sha512` composite (ML-DSA-44 plus Ed25519, LAMPS construction) from the library, `dkim2d`, the adapters, `dkim2ctl`, the OpenAPI contract, the Rspamd contrib, and the vectors. The DKIM working group has not settled the DKIM2 post-quantum construction (October 2026 list discussion: separate multiple signatures, LAMPS composite, or plain ML-DSA-44; to be revisited at IETF 127), so the implementation does not ship a construction that may not be standardized. The baseline stays `draft-ietf-dkim-dkim2-spec-07` plus `draft-ietf-dkim-dkim2-dns-01` with this documented deviation (`DKIM2-ISSUE-0019`): composite sets are unknown algorithms ignored with `unsupported_algorithm`, `k=mldsa44-ed25519-sha512` records are unsupported key types, composite credentials fail closed, and forward SQL migration `009_remove_composite_algorithm.sql` restores the two-algorithm constraints and refuses to run while composite rows remain. `headerfold` and the adapter refolding stay. |
| 0.1.0-draft | 2026-10-28 | Christian Roessner / Claude | Advanced the message baseline to `draft-ietf-dkim-dkim2-spec-08` and the DNS companion to `draft-ietf-dkim-dkim2-dns-02`. Draft identifiers, generated contracts, versioned vectors (with Draft-07 and DNS-01 copies under `testdata/vectors/history/`), draft-bound goldens, and section citations (new Sections 13.1 and 16.2) move together without a protocol behavior change; behavior changes follow the work packages in `docs/specs/draft-08-migration-disposition.md`. |
| 0.1.0-draft | 2026-10-28 | Christian Roessner / Claude | Remapped verification states to Draft-08 Section 14.1 "Fully Verified DKIM2 Message": timestamp, envelope, MAIL FROM and `d=` alignment, `nd=`, custody adjacency (new `custody_mismatch`), unmet out-of-band, and From-authenticity failures are FAIL; a history with a null body Recipe is FAIL `body_history_unavailable` instead of a PASS with partial history and transit or revision signing refuses it; Recipe schema and application errors are PERMERROR `invalid_recipe`, separate from `invalid_recipe_json`. `policy.ProtocolForVerificationReason` is the single owner of the reason-to-state classification. Policy verdicts, Milter, and Exim SMTP outcomes are unchanged except for the null body Recipe history, which strict mode now rejects. |
| 0.1.0-draft | 2026-10-28 | Christian Roessner / Claude | Added Draft-08 Section 3.4 pure ML-DSA-44 (`mldsa44`) for verification and signing. `internal/cryptodkim2` owns each algorithm's message representative (SHA-256 digest for `rsa-sha256` and `ed25519-sha256`, the complete Section 12.8 input for `mldsa44`, signed with hedged `crypto/mldsa` and the context string `DKIM2`), exact 1312/2420-octet key and signature sizes, per-algorithm signature caps, and the ML-DSA runtime guard (the FIPS 140-3 Go Cryptographic Module v1.0.0 fails closed). DNS `k=mldsa44` with a raw `p=` is a local interpretation (`DKIM2-ISSUE-0020`); the signer emits `rsa,ed25519 \| mldsa44`; `PrivateKeySignRequest` carries the message representative; the composite stays unimplemented (`DKIM2-ISSUE-0019` superseded). |
| 0.1.0-draft | 2026-10-28 | Christian Roessner / Claude | Added the RSA signing floor: signing credentials, loaded signing profiles, and `dkim2d` custody keys require RSA moduli of at least 2048 bits (Draft-08 Section 3.2 SHOULD made a local MUST, `MinSigningRSABits`); verification keeps 1024 to 8192 bits. |
| 0.1.0-draft | 2026-10-28 | Christian Roessner / Claude | Replaced the DSN signing identity with the Draft-08 Section 16.2 resolver: `Signer.ResolveDSNSigningIdentity` binds only a local `delivery_status` profile domain that relaxed-matches an `rt=` address of the returned original's highest DKIM2-Signature and makes the report From Authentic (Sections 11, 12.4), RFC 3464-linked recipients first, then `reporting_domain` when it matches, then the most specific domain. The derived "embedded highest `d=`" identity and the unconditional reporting identity are removed; `reporting_domain` keeps its stable path with the new meaning "preferred candidate when matching". A report without such a domain leaves unsigned: `/v1/dsn/sign` answers 204 with the closed `X-DKIM2-Unsigned-Reason`, adapters continue without mutation, and `dkim2d_dsn_unsigned_total{unsigned_reason}` counts it. Propagation refuses a completion `d=` that does not relaxed-match the previous hop's `rt=` (`forbidden_identity_misaligned`). |
| 0.1.0-draft | 2026-10-28 | Christian Roessner / Claude | Moved trace-field placement to the top of the header block (Draft-08 Sections 9 and 10, RFC 5322 Section 3.6 SHOULD): the Milter inserts this hop's `Message-Instance`, `DKIM2-Signature`, and optional `X-DKIM2-Info` with `SMFIR_INSHEADER` index 0 in reverse plan order, which lands above Postfix's own `Received` field, and the Exim transport filter prepends the same block above Exim's `Received` field. The action plan is unchanged and documents the top-down block order. Verification and the Section 16.3 rebuild are placement-independent. Library completed-message outputs still append. The Postfix profile pins the queued top-of-header order. |
| 0.1.0-draft | 2026-10-28 | Christian Roessner / Claude | Moved library completed-message placement to the top of the header block through the single owner `rawmsg.PrependValidatedFields`. The signing completion proof identifies this hop's fields by `m=` and `i=` instead of the last physical `DKIM2-Signature` and still rejects forged, altered, or reordered protocol fields. `/v1/revise/batch` `insertion_offset` is always 0 and its fields are top-down. Propagated DSNs are top-placed and pinned by the Postfix profile. |
| 0.1.0-draft | 2026-10-28 | Christian Roessner / Claude | Completed the Draft-08/DNS-02 migration: the Postfix not_local fixture reports a foreign-addressed message as Section 16.2 requires, the datasource hard limits follow the one-handle-per-credential derivation (393216 handles, 1179648 records), `VerifierHop.signature_algorithms` lists only the verified Section 3 algorithms (no `rsa-sha512` or `ed25519-sha512`, at most three), the Rspamd Policy E2E projection bindings follow the producer for Draft-08, `make guardrails` also runs the tools-module runner tests and the Rspamd projection binding lock, the reviewed library API baseline moved to the Draft-08 surface, and the operator guide `docs/operator/draft-08-migration.md` records the upgrade and rollback. |
| 0.1.0-draft | 2026-10-29 | Christian Roessner / Claude | Replaced the standalone-only `valkey` replay backend (valkey-go, auditor principal, operator attestation, revalidation loop) with the `redis` backend (`cmd/dkim2d/internal/replay/redisstore`, go-redis v9.22.0) for standalone, Sentinel, and cluster Redis 7.0+ or Valkey 7.2+, configured under `replay.redis`. Writes carry a per-operation nonce (`v2:<nonce>`, `pending:<expiry-ms>:<nonce>`) so client retries, failover, and redirects recognize their own commit; the lease takeover is a single-key Lua compare-and-set; legacy `v1` and `pending:<expiry-ms>` values stay readable and key derivation is unchanged. Startup checks the version floor and `noeviction`, a `PING` health probe drives readiness, and `replay.valkey.*`, `replay.revalidate_interval`, and backend `valkey` fail with `config_removed_field` pointing to `docs/operator/replay-redis-migration.md`. Breaking configuration change for release v0.2.0. |
| 0.1.0-draft | 2026-11-02 | Christian Roessner / Claude | Advanced the message baseline to `draft-ietf-dkim-dkim2-spec-11` (DNS stays `draft-ietf-dkim-dkim2-dns-02`). Verification gains the fifth state NONE (`/v1/process` HTTP 200 with `dkim2=none`), the Section 3.8 Domain Policy Record (`internal/keyresolver` owns parsing and selection, `internal/verify` the two-way Authentic From match and its result algebra, evaluated after every signature proof and before the replay projection), the reasons `from_subdomain_forbidden`, `domain_policy_temporary`, `domain_policy_ambiguous`, and `domain_policy_invalid`, the Section 3.7 version filter before key-record uniqueness with a carry bound of eight TXT records, PERMERROR for a null body Recipe, and the Section 2.14 base64string grammar without leading or trailing FWS. Library verifiers and signers require an explicit subdomain-From choice; `dkim2d` adds `verification.domain_policy.allow_subdomain_from` (default true) and `--domain-policy-strict` on the DNS export. Signers stay downward only. `X-DKIM2-Info` `date=` becomes the behavior date. See `docs/specs/draft-09-migration-disposition.md` and `docs/operator/draft-09-migration.md`. |
| 0.1.0-draft | 2026-11-20 | Christian Roessner / Claude | Advanced the DNS companion to `draft-ietf-dkim-dkim2-dns-04` (message baseline stays `draft-ietf-dkim-dkim2-spec-11`). DNS-03 defines the `k=mldsa44` key type and the Domain Policy Record that the implementation already read, deprecates `h=`, `n=`, `s=`, and `t=`, and drops the composite and SHA-512 algorithm names. Two behaviors change: a key-record `p=` value must carry the terminal Base64 padding it needs (DNS-03 Section 2.3; header fields and key records now share `tagvalue.ParseBase64String`), and a Domain Policy Record whose `f=` value is outside the DNS-03 Section 5.2 grammar is `domain_policy_invalid` instead of being read leniently. The DNS vector corpus moved to `testdata/vectors/draft-ietf-dkim-dkim2-dns-04/` with the DNS-02 corpus kept under `history/`. The disposition is `docs/specs/dns-03-migration-disposition.md`. |

## 1. Purpose

This document defines the first architecture baseline for a Go reference
implementation of DKIM2. The immediate goal is not to freeze a final public API.
The goal is to establish precise implementation boundaries before protocol code
is written.

The design uses these reviewed behavior baselines as its source of truth:

- `draft-ietf-dkim-dkim2-spec-11`
- `draft-ietf-dkim-dkim2-dns-04` for the implemented DNS behavior and vectors.

The DNS-03 migration disposition, including every behavior change and local
interpretation, is recorded in `docs/specs/dns-03-migration-disposition.md`;
the Draft-09 disposition is `docs/specs/draft-09-migration-disposition.md`.
Both migrations are complete. Earlier dispositions remain under `docs/specs/`.
Historical audit records retain their original identifiers.

The repository does not silently rename baselines: durable identifiers and
versioned vectors migrate together in a separately reviewed update.

The DKIM2 specification is still in draft form. The implementation must
therefore make draft-version dependencies explicit in code, tests, vectors, and
documentation. When DKIM2 becomes stable, this architecture should be sharpened
in a new version rather than silently edited into a different design.

## 2. Executive Summary

The project should be built as a standalone Go library first, with adapters
around it. The repository uses `go.work` for local development, but the library
is its own module and should be publishable independently of the adapter
implementations.

Initial modules:

- Root library module: the DKIM2 reference library at the canonical module
  path `github.com/croessner/dkim2`, located at the repository root. The public `github.com/go-dkim2/dkim2`
  repository is a source mirror, not an alternative module identity.
- `cmd/dkim2d`: an HTTP/JSON service module.
- `cmd/dkim2-milter`: a Milter adapter module.
- `cmd/dkim2ctl`: an OpenAPI-generated client and test-client module.

The initial adapters are:

- `dkim2d`: an HTTP/JSON service.
- `dkim2-milter`: a Milter adapter that calls `dkim2d` at EOM time.
- `dkim2ctl`: an OpenAPI-backed CLI/test client for vectors, reproducible
  diagnostics, and daemon integration testing. It may later grow operator
  commands, but the initial role is test and conformance work.

The Exim integration is treated as its own adapter family, not as a
Milter variant. Exim has native message-processing hooks with different
fidelity, build, and action semantics from libmilter-style MTAs.

The core library must own all DKIM2 semantics:

- Raw RFC 5322 message modeling.
- DKIM2 header parsing and formatting.
- Header and body canonicalization.
- Message hash calculation.
- Message-Instance handling.
- Recipe generation and recipe application.
- DKIM2-Signature signing and verification.
- DNS key lookup and key validation.
- Chain-of-custody verification.
- Structured protocol result reporting with local-policy decisions kept
  distinguishable from cryptographic correctness.

Adapters must not duplicate protocol logic. They translate transport-specific
input and output into the core model.

The most important engineering rule is this:

> The reference implementation signs and verifies a controlled RFC 5322 message
> representation, not a friendly mail object reconstructed by a generic parser.

That rule keeps the implementation honest for line endings, header occurrence
order, folding, body bytes, recipe boundaries, and future test vectors.

## 3. Core Design Principles

### 3.1 Precision Before Convenience

DKIM2 is sensitive to exact message state. The implementation must treat email
as structured bytes with controlled views, not as a generic message object that
can be parsed and reserialized at will.

The core must preserve:

- Header field occurrence order.
- Header field names as seen and canonical lowercase names.
- Header field raw values and unfolded values.
- Body bytes after the SMTP-relevant transport state that the verifier is
  expected to receive.
- CRLF handling decisions.
- Line indexes for recipe generation and application.
- EAI/SMTPUTF8-relevant message values as bytes. Draft-09 Section 18 defines
  the only EAI transformation: SMTP and From domains are mapped from U-labels
  to A-labels before recording and comparison, owned by
  `internal/domainname`; local parts are never changed.

The core must not depend on `net/mail` for canonicalization, signing, recipe
handling, or verification. Standard library parsers can be useful for optional
diagnostics, but they must never be the protocol source of truth.

Until the DKIM2 EAI section is complete, the implementation must not invent
Unicode, IDNA, or local-part normalization rules. EAI-capable inputs should be
preserved byte-for-byte in the protocol paths that DKIM2 signs or verifies.

### 3.2 Library First, Adapters Second

The reference implementation should be useful without a daemon or Milter. The
Go library module should allow tests and other programs to call the protocol
engine directly.

The adapter stack is:

```text
cmd/dkim2-milter module      cmd/dkim2d module      cmd/dkim2ctl module
          |                        |                        |
          |                        +-----------+------------+
          |                                    |
          |                         OpenAPI HTTP contract
          |                                    |
          +------------------------+-----------+
                                   |
                    standalone DKIM2 library module
                 current path: github.com/croessner/dkim2
                                   |
                 raw message, canonicalization, recipes,
                    signatures, keys, policy, service API
```

`go.work` is a development convenience, not the product boundary. Once adapter
code imports the library, command modules should require the library module in
their own `go.mod`; the workspace will select the local root library module
during development. Released command modules should depend on tagged library
versions. Local `replace` directives should only be needed when an adapter is
developed outside this workspace.

Before candidate preparation, an adapter that imported the unpublished library
used the non-releasable sentinel `github.com/croessner/dkim2 v0.0.0` and one
exact workspace bootstrap. The `v0.1.0-rc.1` candidate boundary replaces that
sentinel with `github.com/croessner/dkim2 v0.1.0-rc.1` and removes the
workspace bootstrap. Before a public library tag exists, a private deterministic GOPROXY
built from exact candidate bytes proves standalone resolution with
`GOWORK=off`, checksum-database and network access disabled, tidy readback,
tests, vet, and builds. Command modules never contain local replace directives.

Since `v0.3.3` the library module is published from the repository root.
All five commands and the tools module must require the same library
release. The draft-11 transition pins `github.com/croessner/dkim2 v0.5.0`.
Before tagging, build the release module zip from the exact candidate
file inventory using the Go module zip rules, including dot files and
excluding nested modules and vendor. Use an isolated file proxy and
module cache to prove each standalone build with `GOWORK=off`. Confirm
the checksums against the public checksum database after publication.
Never substitute the historical RC proof zip, which omits dot files.
Changing a root file requires regenerating the candidate checksums.
The nested module manifests themselves do not enter the root archive.

Workspace products build from the checked-out library with vendored
dependencies. Go reports local workspace modules as `(devel)` when
building without VCS metadata. Release provenance binds those bytes
to the annotated tag and commit. Separately built commands resolve
the pinned library and expose its version and checksum in Go build info.

### 3.3 OOP and DRY in Go Terms

Go does not use class-based OOP, but the project should still use strong object
boundaries:

- Small interfaces for replaceable dependencies.
- Domain structs with explicit invariants.
- Constructors that validate protocol objects.
- Methods on protocol types when behavior naturally belongs to the type.
- Service objects for use cases that coordinate multiple domain components.
- No global mutable state.

DRY is important, but reference readability is also important. The rule should
be:

- Never duplicate protocol rules.
- Do not hide protocol rules behind overly clever generic helpers.
- Prefer named, testable helpers over implicit behavior.
- Keep draft-section references near code that implements non-obvious rules.

### 3.4 Secure by Default

Security behavior must be the default, not an optional hardening layer.

Default behavior:

- No network calls without context deadlines.
- DNS lookup limits and negative-result handling.
- Maximum message size limits.
- Maximum header count and header length limits.
- Maximum recipe size and recipe expansion limits.
- Strict base64 decoding rules where the draft requires padded base64.
- Safe JSON decoding with unknown-field policy defined per API version.
- Algorithm allow-listing.
- Key validation before cryptographic use.
- No private-key material in logs.
- No full-message logging by default.
- Error messages that are operationally useful but do not leak secrets.

### 3.5 Testability as Architecture

Every protocol rule should have a narrow unit test. Larger flows should be
covered by golden vectors and integration tests. The implementation should be
designed so test fixtures can inject:

- A deterministic clock.
- A deterministic nonce source.
- Static DNS key records.
- Known private keys.
- Synthetic SMTP envelope state.
- Draft-version-specific expected errors.

### 3.6 Module Boundary Hygiene

The Go module boundary is part of the architecture:

- The reference library is the root module at the repository root (nested
  `cmd/*`, `tools/`, and `contrib/` helper modules are excluded).
- Adapter implementations live in separate modules under `cmd/`.
- Adapter-specific dependencies must not appear in the library module.
- The library exposes a public facade at its module root. Its current path is
  `github.com/croessner/dkim2`; any future publication-path change requires an
  explicit module migration.
- Internal implementation packages should remain under `internal`.
- Command modules should normally import only the public library facade.
- Temporary local development uses `go.work`; releases use tagged module
  versions.

This keeps a consumer that only wants DKIM2 verification from also inheriting
HTTP server, Milter, configuration, metrics, or deployment dependencies.

### 3.7 Service Foundation Dependencies

The command and service modules should use a deliberate service foundation that
matches the operational style of sibling projects while preserving the library
boundary:

- Cobra owns command surfaces for `dkim2d`, `dkim2-milter`, and `dkim2ctl`.
- Viper owns configuration file and environment loading in command modules.
- Typed configuration structs own validation and stable path semantics.
- Uber Fx owns runtime dependency composition for `dkim2d`.
- `log/slog` owns structured logging through a central provider.
- OpenTelemetry owns distributed traces through a central observability runtime.
- Prometheus owns metrics through a process-local registry.
- OpenAPI owns the HTTP contract and generated client/server DTOs.
- The pinned OTLP HTTP exporter participates in the workspace graph selecting
  `x/net v0.65.0`. Go 1.27.5 synchronizes pruned indirect requirements and
  module sums; the workspace stale-metadata check must track that complete graph.
- `golangci-lint`, `go vet`, `go test`, race tests, OpenAPI checks, and
  `govulncheck` belong in guardrails.

These dependencies should not leak into the library module unless a later
architecture version explicitly changes that boundary.

### 3.8 Root-Cause and Reproducer Policy

The reference implementation should prefer root-cause fixes over symptomatic
workarounds. Parser laxness, downgraded validation, skipped canonicalization
checks, policy bypasses, and test expectation weakening are not acceptable
substitutes for fixing the actual defect.

Bug work should start with a meaningful reproducer whenever practical:

- Unit reproducer for parser, canonicalization, recipe, signature, policy, or
  datasource behavior.
- Golden vector for protocol-state regressions.
- HTTP/OpenAPI reproducer for daemon contract behavior.
- Public-socket or Milter-flow reproducer for adapter behavior.

Good reproducers should stay in the repository as regression coverage.

## 4. Proposed Repository Layout

The first project layout is:

```text
.
├── go.work
├── Makefile
├── AGENTS.md
├── POLICY.md
├── .golangci.yml
├── README.md
├── .codex/
│   └── skills/
│       ├── dkim2-spec-conformance/
│       ├── dkim2-senior-go-architect/
│       ├── dkim2-mail-domain/
│       ├── dkim2-openapi-service/
│       ├── dkim2-datasource-provider/
│       ├── dkim2-observability/
│       ├── dkim2-milter-adapter/
│       ├── dkim2-security-testing/
│       └── dkim2-review-audit/
├── docs/
│   ├── ARCHITECTURE.md
│   ├── agent-skills/
│   │   └── README.md
│   └── specs/
│       └── openapi/
│           ├── README.md
│           ├── dkim2d.yaml
│           ├── oapi-codegen.server.yml
│           └── oapi-codegen.client.yml
├── go.mod
├── doc.go
├── internal/
│   ├── rawmsg/
│   │   └── doc.go
│   ├── canonical/
│   │   └── doc.go
│   ├── instance/
│   │   └── doc.go
│   ├── signature/
│   │   └── doc.go
│   ├── recipe/
│   │   └── doc.go
│   ├── keyresolver/
│   │   └── doc.go
│   ├── datasource/
│   │   └── doc.go
│   ├── observability/
│   │   └── doc.go
│   ├── policy/
│   │   └── doc.go
│   └── service/
│       └── doc.go
├── cmd/
│   ├── dkim2d/
│   │   ├── go.mod
│   │   ├── README.md
│   │   └── internal/
│   │       ├── app/
│   │       │   └── doc.go
│   │       ├── config/
│   │       │   └── doc.go
│   │       └── httpjson/
│   │           └── doc.go
│   ├── dkim2ctl/
│   │   ├── go.mod
│   │   ├── README.md
│   │   └── internal/
│   │       └── testclient/
│   │           └── doc.go
│   └── dkim2-milter/
│       ├── go.mod
│       ├── README.md
│       └── internal/
│           └── milter/
│               └── doc.go
└── testdata/
    └── vectors/
        └── README.md
```

Expected future additions:

```text
docs/
├── ADR-0001-adapter-boundaries.md
├── API.md
├── SECURITY.md
├── TESTING.md
├── specs/openapi/
└── reference/

internal/
├── crypto/
├── dnskey/
├── datasource/
├── errors/
├── observability/
└── version/

cmd/dkim2d/internal/
├── app/
├── config/
├── httpjson/
├── observability/
└── datasource/

cmd/dkim2ctl/internal/
├── generated/
└── testclient/

cmd/dkim2-milter/internal/
├── config/
└── milter/

cmd/dkim2-dsn-propagator/internal/
├── app/
├── config/
├── daemon/
├── lmtp/
├── observability/
├── reinject/
└── securefile/

testdata/
├── corpus/
├── fuzz/
└── interop/
```

Package names may be adjusted as the implementation becomes real. The important
part is that responsibilities stay separate.

## 5. Package Responsibilities

### 5.1 Root library module

Public facade for callers that want to embed the reference implementation.

Responsibilities:

- Stable exported request and result types.
- High-level verification and signing entry points.
- Version metadata.
- Public errors where callers need type checks.

Non-responsibilities:

- HTTP server implementation.
- Milter implementation.
- Raw DNS client details.
- Private implementation helpers.

Initial public facade sketch:

```go
type Engine struct {
    // Dependencies are injected through options.
}

func NewEngine(opts ...Option) (*Engine, error)

func (e *Engine) Verify(ctx context.Context, req VerifyRequest) (*VerifyResult, error)
func (e *Engine) Sign(ctx context.Context, req SignRequest) (*SignResult, error)
func (e *Engine) Revise(ctx context.Context, req ReviseRequest) (*ReviseResult, error)
```

The facade should expose protocol results in a structured way. It should not
force callers to parse human-readable messages.

Current verification algorithm vocabulary: `AlgorithmRSASHA256`,
`AlgorithmEd25519SHA256`, `AlgorithmMLDSA44` (pure ML-DSA-44, Draft-09
Section 3.4), and the bounded `AlgorithmUnknown`. The
`mldsa44-ed25519-sha512` composite was a Draft-07 construct that Draft-08
replaced with pure `mldsa44`; it has been removed and is now an unknown
algorithm like any other unknown token: its set is the Section 14.6 step 4
PERMERROR intermediate `unsupported_algorithm`, and a
`k=mldsa44-ed25519-sha512` DNS record is an unsupported key type.

### 5.2 `internal/rawmsg`

Owns the controlled RFC 5322 message representation.

Responsibilities:

- Parse raw RFC 5322 bytes into a loss-aware model.
- Preserve header occurrence order.
- Preserve enough raw data to rebuild the message without accidental semantic
  changes.
- Provide typed access to header fields and body lines.
- Normalize line endings only through explicit policy.
- Detect malformed messages and report precise diagnostics.

Proposed core types:

```go
type Message struct {
    Headers HeaderBlock
    Body    Body
}

type HeaderField struct {
    Index          int
    RawName        []byte
    NameLower      string
    RawValue       []byte
    UnfoldedValue  []byte
    OriginalBytes  []byte
}

type Body struct {
    Bytes []byte
    Lines LineIndex
}
```

Design notes:

- Header values should not be decoded as MIME encoded-words for protocol work.
- MIME structure is not needed for DKIM2 hashes and must not be a signing
  dependency.
- Recipe generation may need line-level body indexing, so line indexing belongs
  near raw message handling.

### 5.3 `internal/canonical`

Implements DKIM2 canonicalization rules.

Responsibilities:

- Body hash input generation.
- Header hash input generation.
- Signature input generation over Message-Instance and DKIM2-Signature fields.
- Strict coverage of the Draft-09 Section 4 excluded-header set, including
  exact ARC exclusions, the `Received-*` class, and future ARC near misses.
  The inventory rationale follows the
  [header-field maintenance survey](https://datatracker.ietf.org/doc/draft-gondwana-email-header-maintenance/)
  and treats `Received-SPF` as the
  [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208) example.
- Stable sorting and duplicate-header ordering rules.
- An immutable Draft-09 Section 4 plus Section 6.2 signed-header relevance
  classifier exposed through a validated fallible method set for recipe
  generation without duplicating the exclusion table.

Design notes:

- Canonicalization must be deterministic and golden-test-heavy.
- There should be no hidden dependency on map iteration order.
- The code should expose intermediate canonical bytes in test-only helpers or
  explicit debug APIs.
- Recipe production code must not import this package. The canonical relevance
  implementation satisfies a recipe-owned consumer interface through normal Go
  method-set compatibility; external integration tests prove the wiring.

### 5.4 `internal/instance`

Owns `Message-Instance` parsing, validation, formatting, and relation to message
hashes.

Responsibilities:

- Parse `m=`, `h=`, and optional `r=`.
- Validate sequence numbers and gaps.
- Represent one or more hash sets.
- Decode and encode recipes.
- Build new Message-Instance fields.
- Associate an instance with the message state it represents.

Important invariants:

- `m=1` is the origin instance.
- Gaps make verification impossible per the draft.
- `sha256` and `sha512` are implemented; decoded values are exactly 32 and 64
  octets respectively, algorithm names are case-sensitive textstrings that are
  unique by exact spelling (`SHA256` is an unknown name, not `sha256`), unknown
  extension names remain forward-compatible, and verification combines the
  hash-sets with the Draft-09 Section 14.7 algebra (`hash-all` with `,`,
  `hash-any` with `|`) through one owner, `verify.evaluateInstanceHashes`,
  used for the current target, every history Message-Instance, the run
  descent, and the headers-only DSN check (where a hash-set passes on its
  header hash).
- Hash algorithms unknown to the verifier are PERMERROR intermediates, never a
  pass; they pass only through another `|` group.
- Base64 values must honor the draft's padding requirement.

### 5.5 `internal/recipe`

Owns recipe generation and application.

Responsibilities:

- Parse decoded JSON recipes after instance-owned base64 decoding.
- Validate the recipe schema.
- Apply recipes to reconstruct previous message instances.
- Generate recipes from before/after message states.
- Bound recipe expansion to prevent resource abuse.

Design notes:

- Recipe generation must be draft-conformant, deterministic, bounded, and
  reproducible, but generated recipes are not required to be minimal.
- Generation is the inverse operation from the current/after source to the
  previous/before target. Header matching uses exact unfolded values within
  case-insensitive name groups; body matching includes exact line terminators
  and framing.
- Generated decoded JSON uses a fixed compact representation and must pass the
  same strict parser and applier limits before success. Padded base64 and
  Message-Instance formatting remain `internal/instance` and M10 concerns.
- Body unavailability is a closed explicit caller policy for content that is
  unrepresentable or forbidden by copy-only disclosure, never a fallback for
  limits, cancellation, or internal failure. Relevant headers have no
  unavailable form and fail closed.
- A later optimization phase can make recipes smaller without changing
  verification semantics or the public model.
- The `b:null` body member must be represented explicitly because body
  unavailability has policy meaning; a null whole recipe is not a valid form.
  Under Draft-09 Section 13 a message whose history contains `b:null` is not
  Fully Verified: verification reports PERMERROR `body_history_unavailable` (Section 14.2) and
  transit or revision signing refuses it, while a signer may still emit
  `b:null` for its own hop (Section 12.1 MAY, `AllowUnavailableBody`).
- Every decoded JSON object key is lowercase, including unknown top-level
  extension keys; header-name keys reject mixed or uppercase spellings,
  including escaped spellings, while message-header matching remains
  case-insensitive.
- Steps are exactly one of `c`, `d`, or `u`. A `u` step carries canonical
  base64 of a line or value that is not valid UTF-8; decoded bytes must not
  contain CR or LF. The generator emits `d` for valid UTF-8 literals and `u`
  otherwise. String budgets apply to the serialized JSON string, so a `u`
  literal is charged its base64 length.
- Header field values are byte strings. The raw-message parser enforces CRLF
  folding only, so RFC 6532 UTF-8 and legacy unencoded 8-bit octets are both
  preserved exactly, hashed as bytes, and reconstructed from `u` steps.
  Any future REST, log, trace, or metric surface for header-derived bytes must
  base64-encode or validate them, because `encoding/json` silently replaces
  invalid UTF-8 with U+FFFD.
- The parser requires a header relevance classifier and rejects recipes for
  header fields that are never signed (Draft-09 Sections 4 and 5.1).

### 5.6 `internal/signature`

Owns `DKIM2-Signature` parsing, validation, formatting, and signature input
assembly.

Responsibilities:

- Parse required tags: `i=`, `m=`, `t=`, `d=`, `s=`.
- Require exactly one chain-of-custody form: `nd=`, or both `mf=` and `rt=`.
- Parse optional tags: `n=`, `f=`, extension tags, including the Draft-09
  `feedhere` flag. Tag names must be lowercase and the final semicolon is
  optional (Draft-09 Sections 8 and 10); algorithm and flag names are
  case-sensitive textstrings.
- Validate signature sequence numbers and gaps.
- Build incomplete signature fields with empty signature values for signing.
- Verify chain-of-custody input at the header level.
- Format signatures without introducing unsafe folding or injection.

Important invariants:

- `i=1` is the origin signature.
- Gaps make the message unsigned per the draft.
- Selectors are unique case-insensitively within one field, and one signing
  algorithm may occur at most twice with different selectors. These bounds
  also apply to extension algorithm tokens and preserve the total-set limit.
- The highest `i=` signature must match the current SMTP envelope when it uses
  `mf=` and `rt=`. A highest signature using `nd=` requires explicit
  out-of-band trust and cannot produce a default verification pass.
- Adjacent custody follows Draft-09 Section 7.1 with the asymmetric relaxed
  match of Section 7.2 (labels are stripped only from Parameter1): an ordinary
  hop matches its `mf=` (Parameter1) against a previous `rt=` (Parameter2); a
  null `mf=` hop and an `nd=` hop match a previous `rt=` (Parameter1) against
  their own `d=` (Parameter2); the hop after `nd=` must use exactly `d=nd`.
  Domain literals never match, and `i=1` is not checked against a predecessor.
- The signature only signs DKIM2 protocol fields, while the message content is
  covered through Message-Instance hashes.

### 5.7 `internal/keyresolver`

Owns DNS key lookup and DKIM2 key record parsing.

Responsibilities:

- Validate ASCII selector/domain components and resolve the absolute
  `selector._domainkey.domain.` owner while preserving dotted selector labels.
- Consume one already-concatenated TXT RR payload while retaining RR boundaries
  and failing closed on a multi-record RRset.
- Parse DNS-03 records through `internal/tagvalue`, including revocation,
  ignored extension/deprecated tags, and the DNS-03 Section 2.3 base64string
  with mandatory terminal padding and canonical pad bits; header fields and
  key records share one Base64 parser. DNS-03 Section 4 deprecates `h=`,
  `n=`, `s=`, and `t=`: `t=` is checked only by the generic tag-list rules
  (duplicates, control bytes, framing, size limits) and is otherwise ignored
  like any unknown tag.
- Decode RSA public DER as either PKCS#1 `RSAPublicKey` or X.509
  `SubjectPublicKeyInfo`, raw 32-byte Ed25519 public keys, and raw 1312-byte
  ML-DSA-44 public keys for `k=mldsa44` (DNS-03 Section 4.2), while reusing
  `internal/cryptodkim2` as the
  authoritative crypto/key-validation owner. Every other `k=` value,
  including the removed Draft-07 composite `mldsa44-ed25519-sha512`, is an
  unsupported key type.
- Distinguish missing, revoked, invalid, ambiguous, unsupported key type,
  algorithm mismatch, temporary, permanent, and provider-contract states.
- Cache only TTL-backed stable results under bounded deterministic LRU policy.
- Coalesce same-key misses with bounded waiters, non-blocking global lookup
  saturation, and explicit final-waiter cleanup ownership.
- Support deterministic fake transports, injected clocks, and instance parent
  contexts without network or global mutable state.

Design notes:

- The root package owns public transport/provider adapters; keyresolver does not
  import the root package or own four-state verification mapping.
- Derived qnames and cache keys are sensitive and never enter errors or results.
- Lowercase `k=` follows the DNS-03 Section 4.2 grammar; no signature
  `q=` API is invented for the active DKIM2 grammar.
- DNSSEC is diagnostic-only. DNS key records never yield testing or
  strict-identity semantics; their historical `t=y`/`t=s` meanings concern
  DKIM1 only.
- A final canceled waiter cancels and owns the flight until a compliant
  transport returns. No helper goroutine masks an injected transport that
  ignores context.

### 5.8 `internal/datasource`

Defines storage-facing abstractions and first providers without binding
protocol code to service frameworks, LDAP, SQL, or a specific secret store.

Responsibilities:

- Define two context-aware exact lookup operations for immutable signing
  profiles and administrative tenant/domain/use policies.
- Own validated opaque profile, tenant, feedback-route, and private-key-handle
  identifiers plus closed provider states, limits, usage, and typed errors.
- Return self-contained same-generation results so policy, profile, and handle
  facts cannot mix across reloads.
- Provide an immutable static memory provider and a strict bounded JSON
  flat-file provider.
- Confine flat-file loading to one owned duplicated directory descriptor and
  publish complete reload generations atomically.
- Keep a failed-reload snapshot only for explicit recovery while making every
  later resolve unavailable until a successful reload.
- Keep provider-specific types out of protocol packages.
- Distinguish absence, ambiguity, inactivity, malformed data, limit failures,
  unavailability, platform limits, cancellation, and internal invariants.
- Support deterministic fake sources for unit and vector tests.

Design notes:

- `internal/datasource/memory` depends only on datasource core.
  `internal/datasource/flatfile` additionally composes the immutable memory
  provider after strict decoding. Neither imports signing or service
  dependencies. `internal/datasource/signingprofile` is the sole package
  that imports both datasource and signing.
- The library signing bridge maps exact provider-neutral handle IDs through an
  immutable registry to inert signing handles. Concrete daemon LDAP and SQL
  providers may load private bytes into that registry, but private material,
  provider rows, paths, signers, callbacks, and capabilities never cross into
  library datasource or REST models.
- Datasource success is administrative selection only. It does not replace
  M10's fresh DNS publication check, hash/recipe/custody validation, route
  authorization, or private signing callback.
- LDAP, PostgreSQL, MySQL, and MariaDB mappings are implemented by daemon-owned providers.
  Deployable schema, DDL, protected configuration, and the separately
  authorized migration workflow remain outside the standalone library.
- Replay interfaces, keys, retention, and providers belong entirely to M12.
- Datasource failures that affect verification or signing correctness should
  fail closed by default.

### 5.9 `internal/observability`

Defines library-safe observation events and policy helpers without binding the
library to concrete exporters.

Responsibilities:

- Define bounded event and attribute types for protocol operations.
- Provide no-op observers for pure library use.
- Support injection of service-level observers from `dkim2d`.
- Keep secret and high-cardinality data out of observation events.

Non-responsibilities:

- OpenTelemetry exporter construction.
- Prometheus registry ownership.
- `slog` handler configuration.

### 5.10 `internal/policy`

Owns local policy decisions over verified protocol facts.

Responsibilities:

- Map sealed protocol results to accept/reject/tempfail/continue decisions.
- Evaluate `feedback`, `feedhere`, and `exploded` flags. Draft-07 Section
  10.10 removed `donotmodify` and `donotexplode`; received spellings are inert
  unknown flags with no policy effect.
- Allow deployments to choose strict, permissive, and testing modes.
- Produce exactly one bounded disposition action for each successful decision.
- Keep policy separate from cryptographic correctness.

Design notes:

- A message can be cryptographically valid and still fail local policy.
- A message can be cryptographically invalid but still be accepted by a
  permissive deployment policy.
- DNS key records carry no policy input: the deprecated `t=` tag is ignored
  (DNS-03 Section 4). Only the explicitly configured local `testing`
  policy mode relaxes a verdict to `continue`, and the authoritative
  verification state remains unchanged.
- The result model must preserve that distinction.

Applicability is decided before this policy engine. A parsed message containing
neither `Message-Instance` nor `DKIM2-Signature` has not started DKIM2
verification and therefore has no four-state result to evaluate. This is not a
permissive override. Partial or malformed DKIM2 protocol state remains
applicable and reaches normal fail-closed verification and policy.

### 5.11 `internal/service`

Coordinates domain packages into use cases.

Core services:

- `Verifier`
- `Signer`
- `Reviser`

The service layer should be where end-to-end workflows live. Lower packages
should stay focused on one protocol concern.

For the current library verifier, service authenticates the verify-owned flag
candidate only after aggregate `PASS` and seals the policy projection from the
authoritative target plus complete signature/key facts. Public
`MaxCheckFacts` and `MaxSignatureFacts` settings are presentation-retention
caps only: they deterministically narrow public detail without rewriting the
four-state result or the complete sealed policy evidence. Hard parser and set
limits remain separate fail-closed input limits. The root `dkim2` facade owns
construction of the policy evaluator, calls it with the sealed projection, and
adapts the immutable decision; service does not duplicate policy mapping or
action planning.

### 5.12 `cmd/dkim2d/internal/app`

Runtime composition for `dkim2d`.

Responsibilities:

- Compose the daemon through Uber Fx.
- Provide lifecycle hooks for HTTP server startup and shutdown.
- Wire typed config, logger, observability, datasource providers, key
  resolvers, and DKIM2 services.
- Keep dependency construction centralized and testable.

### 5.13 `cmd/dkim2d/internal/config`

Configuration loading and validation for `dkim2d`.

Responsibilities:

- Use Cobra/Viper command and config integration.
- Decode into typed configuration structs.
- Expand scalar environment placeholders before validation.
- Preserve secret metadata and redaction.
- Validate stable config paths and unsafe compatibility switches.

### 5.14 `cmd/dkim2d/internal/httpjson`

HTTP/JSON adapter for `dkim2d`.

Responsibilities:

- Decode API requests.
- Enforce request size and timeout limits.
- Call the service layer.
- Encode structured responses.
- Avoid logging message bodies by default.

Non-responsibilities:

- DKIM2 protocol logic, which belongs in the library module.
- Milter-specific action translation.

### 5.15 `cmd/dkim2ctl/internal/testclient`

OpenAPI-backed client and test harness.

Responsibilities:

- Use generated OpenAPI client code.
- Provide vector, fixture, and daemon smoke workflows.
- Offer JSON output for automation.
- Preserve rich transport diagnostics without duplicating REST DTOs.

Initial scope:

- `dkim2ctl` is a test and conformance client first.
- It should send OpenAPI-backed requests to `dkim2d`.
- It should run draft-versioned fixture suites and daemon smoke checks.
- It should emit stable machine-readable JSON for CI and reproducible bug
  reports.
- It should support negative request fixtures for API contract testing.

Future operator scope:

- The binary may become the long-term operator CLI after the daemon API,
  authentication model, authorization model, audit behavior, and redaction
  rules are mature.
- The first command layout should therefore use Cobra command groups that can
  later accept operational subcommands without changing the binary name.
- Early test-client commands must not require privileged mutation APIs.
- Any later operational mutation command must have explicit authn/authz,
  audit, confirmation, and redaction semantics.

### 5.16 `cmd/dkim2-milter/internal/milter`

Milter adapter implementation.

Responsibilities:

- Collect SMTP session metadata.
- Collect envelope sender and recipients.
- Collect headers and body chunks.
- Call the HTTP/JSON service at EOM.
- Apply returned actions using Milter operations.
- Map service decisions to SMTP replies.

Important limitation:

Milter APIs may not expose the exact original RFC 5322 header bytes in the same
form as a raw message source. The Milter adapter must therefore declare its
fidelity mode. It can still be operationally useful, but the reference parser
and vector runner must operate on raw RFC 5322 bytes.

## 6. Domain Model

The initial model should separate four things that are often conflated:

- Raw message state.
- DKIM2 protocol fields.
- SMTP envelope state.
- Local decision and mutation actions.

### 6.1 Raw Message State

```go
type RawMessage struct {
    HeaderBlock HeaderBlock
    Body        Body
}
```

The raw message object should be immutable once parsed. Mutations should create
a `MutationPlan` or a new message object. This prevents accidental changes from
corrupting hash or signature calculations.

### 6.2 DKIM2 Protocol Fields

```go
type MessageInstance struct {
    Number  uint64
    Hashes  []HashSet
    Recipe  RecipeRef
}

type DKIM2Signature struct {
    Sequence       uint64
    InstanceNumber uint64
    Timestamp      time.Time
    MailFrom       MailboxPath
    RcptTo         []MailboxPath
    NextDomain     string
    Domain         string
    Signatures     []AlgorithmSignature
    Flags          SignatureFlags
    Nonce          []byte
}
```

The model should keep parsed protocol fields separate from their original header
field bytes. Both are useful: parsed values for logic, original bytes for
diagnostics and strict reconstruction.

### 6.3 SMTP Envelope State

```go
type Envelope struct {
    MailFrom MailboxPath
    RcptTo   []MailboxPath
    HELO     string
    RemoteIP netip.Addr
}
```

The current envelope is mandatory for normal inbound DKIM2 verification
because the latest `DKIM2-Signature` must match the actual `MAIL FROM` and
`RCPT TO` values. Draft-09 permits a highest signature with `nd=` only when
out-of-band arrangements exist; the secure default is non-success unless that
trust is explicitly modeled.

### 6.4 Result State

```go
type VerificationResult struct {
    State        ResultState
    Protocol     ProtocolFindings
    Chain        ChainFindings
    Instances    []InstanceFinding
    Signatures   []SignatureFinding
    Policy       PolicyFinding
    Actions      []Action
}
```

The result must be machine-readable first. Human-readable strings are secondary.

## 7. HTTP/JSON API Sketch

The first daemon API should be explicit, versioned, and boring.

Endpoint sketch:

```text
POST /v1/verify
POST /v1/sign
POST /v1/revise
POST /v1/process
GET  /healthz
GET  /readyz
```

`POST /v1/process` returns HTTP 200 with the Draft-09 Section 14.1 `NONE`
state when the parsed message has neither DKIM2 protocol field family. That
response means verification was not applicable: no DNS lookup, policy
evaluation, replay check, or terminal MTA decision occurred. Its policy is the
fixed `continue`/`none` object, replay is `not_checked`, and the only possible
action is the reasonless `dkim2=none` Authentication-Results report when a
reporting authority is configured. `NONE` is a transport-boundary projection
of the library's pre-verification applicability classification; the library
result states and the policy evaluator never see it. Applicable messages
retain the HTTP 200 response with the exact four-state verification, policy,
replay, disposition, and action plan.

For a multi-instance PASS, the HTTP 200 policy object preserves the sealed
full-chain compliance and feedback-history states produced by verification.
Those values are generated-contract enums, not adapter inference. In
particular, testing policy may legitimately return
`PASS`/`continue`/`not_checked` together with `not_requested` compliance and
`complete` feedback history; serialization of that row must not turn a valid
non-terminal result into an internal service failure.

`/v1/process` can combine verify, revise, sign, and action planning for Milter
use. The narrower endpoints are useful for tests and operational tools.

Request sketch:

```json
{
  "api_version": "v1",
  "operation": "process",
  "draft": "draft-ietf-dkim-dkim2-spec-11",
  "smtp": {
    "mail_from": "<bounce@example.org>",
    "rcpt_to": ["<user@example.net>"],
    "helo": "mx1.example.org",
    "remote_ip": "192.0.2.10"
  },
  "message": {
    "format": "raw_rfc5322_base64",
    "raw_rfc5322_base64": "..."
  },
  "options": {
    "mode": "inbound",
    "policy": "strict",
    "add_authentication_results": true
  }
}
```

Response sketch:

```json
{
  "api_version": "v1",
  "result": "pass",
  "verdict": "accept",
  "errors": [],
  "findings": [],
  "actions": [
    {
      "type": "add_header",
      "name": "Authentication-Results",
      "value": "mx.example.net; dkim2=pass header.d=example.org"
    }
  ]
}
```

Action types should be intentionally small:

- `accept`
- `reject`
- `tempfail`
- `add_header`
- `change_header`
- `delete_header`
- `replace_body`
- `quarantine`
- `log_event`

Every action must document whether it is safe for Milter, raw message rewrite,
or both.

### 7.1 OpenAPI as Contract Authority

The complete-fanout adapter at `POST /v1/revise/batch` uses the unchanged public
library to verify original SMTP evidence, seal every actual local/external copy,
and sign only unrestricted external results with private one-recipient route
tickets. Local delivery remains independent. Each external result is an exact
append-only header delta bound to the caller's plan and original/current/result
digests. Optional same-tenant `via` makes an ordinary controlled intermediate
revision before the final prepared envelope; both signatures are released
together. Signing profiles and intermediate-domain authority use one generation
lease. Null-sender received DSNs use the existing propagation service instead.
`GET /v1/revise/batch/capabilities` requires the same dedicated batch capability
and current readiness and advertises actual bounds without signing or DNS work.
See [the complete contract](specs/implementation/batch-revision.md); no caller
flag or asserted pass is promoted to cryptographic evidence.

`docs/specs/openapi/dkim2d.yaml` is the source of truth for `dkim2d` REST
behavior. The service should not grow hand-written routes that bypass the
contract. Generated code should provide:

- Server request and response DTOs at the HTTP boundary.
- Client DTOs and transport for `dkim2ctl`.
- Operation identifiers for logs, traces, metrics, and tests.
- Reproducible generated artifacts checked by guardrails.

The first OpenAPI generator should be `oapi-codegen` pinned to
`v2.8.0`:

```text
github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.8.0
```

The pinned generator belongs to the build toolchain, not to runtime protocol
logic. It should be managed through a repository-local tool-pinning mechanism
and invoked through `go generate` or `make generate-openapi`, never through an
implicit `latest` dependency.

Generation rules:

- Commit generated server, client, and model artifacts.
- Review generated diffs before they are executed or released.
- Keep generator configuration files in `docs/specs/openapi/`.
- Use strict server generation for the daemon boundary when practical.
- Prefer standard-library HTTP integration unless the service layer needs a
  stronger reason to add a router dependency.
- Keep generated packages behind adapter packages; domain packages must not
  import generated REST types.
- Add a guardrail that regenerates OpenAPI artifacts and fails when committed
  generated code is stale.
- Treat generator upgrades as explicit dependency changes with release-note
  review, generated-code review, and regression tests.

The active `DraftVersion` enum contains only
`draft-ietf-dkim-dkim2-spec-11`. Since Draft-06 the public verification reasons
include `duplicate_hash_algorithm`, `invalid_recipe_json`, and
`duplicate_selector`; Draft-08 Section 10.9 removed the per-algorithm cap, so
the Draft-06/07 `too_many_signatures` reason no longer exists. The OpenAPI
document owns these values and every generated consumer must reject unknown
enum values rather than default them.

Domain packages should not import generated REST types. HTTP handlers adapt
generated DTOs into explicit DKIM2 domain requests and adapt domain results
back to generated DTOs.

The M13 production contract is deliberately inbound-only: it exposes current
verification, policy, and replay results but no signing, revision, message
mutation, or action plan. M16 owns the first production HTTP sign/revise
contract, the M11 datasource-to-signer bridge, the private signing backend, the
generated OpenAPI extension, and an adapter-safe mutation/action plan before
Milter EOM integration. M17 reuses that service contract for Exim integration.

Starting with the M16 contract, `dkim2d` may return action-plan entries that add
`Authentication-Results` header fields. This is a local trust-boundary output
format, not DKIM2 protocol state. It must be disabled or explicitly configured
by deployment policy, generated by a strict formatter, and tested to avoid raw
errors, secrets, protected values, raw recipient lists, and unbounded text.

### 7.2 Configuration and Runtime Composition

`dkim2d` should use Cobra and Viper for command/config surfaces and Uber Fx for
runtime composition. The intended path is:

```text
Cobra command
  -> Viper config sources
  -> scalar env placeholder expansion
  -> typed config decode
  -> typed validation
  -> Fx providers
  -> runtime lifecycle
```

Important rules:

- Configuration lives in command modules, not in the protocol library.
- Defaults must be inspectable.
- Effective non-default config should be inspectable without exposing secrets.
- Protected output requires explicit operator intent and redaction policy.
- Missing environment variables fail closed.
- Map keys are never environment-expanded.
- Unsafe compatibility switches require explicit config.

### 7.3 Observability Runtime

Observability should follow a central-provider model:

- `slog` is the structured logging API.
- OpenTelemetry is used for traces.
- Prometheus is used for metrics.
- The daemon owns exporters, registries, handlers, and lifecycle.
- The library emits bounded observation events through injected interfaces.

The daemon's OTLP/HTTP exporter may address a canonical local or remote HTTPS
collector. The validated URL hostname is the sole TLS peer identity; a
separate server-name override would create ambiguous authority and is not part
of the stable config. The exporter uses only its generation-protected CA pool,
exact TLS 1.3, and a proxy-free, redirect-free bounded client. This outbound
authority is independent of the daemon's inbound listener. The inbound default
remains loopback-only; its explicit private-container-network mode terminates
TLS 1.3 natively, validates one internal-PKI server identity at startup, and
retains route capabilities as application authorization.

Telemetry uses a tiered allowlist. Default telemetry is intentionally boring
and low-cardinality. Richer DKIM2-specific diagnostics are available only
through explicit debug modules, and even then only as bounded, redacted,
hashed, or bucketed values.

Default logs and traces may carry:

- Operation name.
- Result class.
- Verdict.
- Reason class.
- Error class.
- Draft version.
- Algorithm family.
- Hash algorithm.
- Signature algorithm.
- Policy mode.
- Route template.
- HTTP method.
- HTTP status class.
- Datasource kind.
- Datasource result class.
- Replay state.
- Duration.
- Message size bucket.
- Recipient count bucket.
- Signature count bucket.
- Chain length bucket.
- For DSN signing only, one terminal pre-policy evidence stage from the closed
  parser/verification/linkage vocabulary and its result class.

The local Milter operator log additionally carries a bounded, independently
validated processed-domain projection on `message.completed`. Inbound uses
distinct canonical ASCII DNS recipient domains; originator and ordinary transit use
the exact selected signing domain. The projection never includes mailbox local
parts, is capped at eight visible domains with an exact distinct count and
truncation flag, and is never promoted to a Prometheus label or remote trace
attribute.

Default Prometheus labels must be stricter than logs and traces. They may use
only stable low-cardinality labels. Buckets belong in histogram or summary
measurements, not in high-cardinality labels.

Explicit debug modules may add bounded diagnostics:

- `debug.identity_hashes`: keyed hashes of signer domain, selector, sender
  domain, and recipient domain set.
- `debug.message_shape`: message size bucket, recipient count bucket,
  signature count, chain length, header count bucket, and body hash algorithm
  class.
- `debug.network`: remote IP prefix, HELO shape class, TLS state class, and
  authenticated upstream class when available.
- `debug.dns`: DNS result class, lookup duration, cache result, resolver class,
  and DNSSEC diagnostic state when available.
- `debug.datasource`: provider kind, result class, latency bucket, and
  degraded-state reason class.
- `debug.replay`: replay state, replay-key algorithm version, retention bucket,
  and store result class.

Debug identity hashes must use a deployment-local keyed hash so values are
stable enough for local diagnosis but not portable correlation identifiers.
Unknown telemetry attributes are rejected by tests and configuration
validation.

Telemetry must never carry:

- Private keys.
- Raw RFC 5322 messages.
- Raw body content.
- Raw header values.
- Full recipient lists.
- Raw sender local parts.
- Raw recipient local parts.
- Raw `Message-ID` values.
- Raw `DKIM2-Signature` fields.
- Raw `Message-Instance` fields.
- Raw replay keys.
- Raw Valkey or Redis keys.
- Raw DNS TXT records.
- Raw LDAP DNs.
- Raw SQL text.
- Raw datasource queries.
- Bearer tokens.
- Passwords.
- Protected configuration values.
- Unbounded error strings.

Prometheus labels must use a low-cardinality allowlist. Candidate labels:

```text
operation
result
verdict
reason_class
error_class
algorithm_family
hash_algorithm
signature_algorithm
draft
policy_mode
route
method
status_class
datasource_kind
datasource_result_class
cache_result
replay_state
```

Forbidden labels:

```text
username
recipient
sender
signer_domain
sender_domain
recipient_domain
signer_domain_hash
selector
selector_hash
message_id
session_id
request_id
trace_id
client_ip
remote_addr
remote_ip_prefix
selector_nonce
private_key_id
raw_error
ldap_dn
sql_text
valkey_key
redis_key
token
password
body_hash
header_hash
```

### 7.4 Datasource Provider Model

The implemented M11 datasource domain owns these operational facts beyond DNS:

- Signing profiles.
- Exact selector/algorithm/public-key-to-opaque-handle bindings inside a
  profile.
- Exact domain and tenant policy selected by `(tenant, domain, use)`.
- Optional feedback routing policy.
- Strict compatibility and closed rollout state.

The provider interface exposes exact `ResolveProfile` and `ResolvePolicy`
operations. Both return immutable complete same-generation results. There is no
wildcard, suffix, tenant-default, provider-chain, first-row, or stale-snapshot
fallback.

General datasource provider classes:

- In-memory provider for tests and examples.
- Flat-file provider for the first public preview.
- LDAP provider in `cmd/dkim2d`, with verified TLS, critical RFC 2696 paging,
  immutable generation loading, and RFC 4528 publication fencing.
- PostgreSQL provider in `cmd/dkim2d`, with verified TLS, fixed keyset queries,
  repeatable-read loading, and transactional publication fencing.
- MySQL/MariaDB provider in `cmd/dkim2d`, with typed verified-TLS driver
  configuration, fixed keyset queries, explicit read-only repeatable-read
  sessions, immutable InnoDB generations, and singleton-lock publication
  fencing.

Replay storage is modeled separately in the replay-store interface. The
Redis-compatible provider (Redis or Valkey) is the default production replay
backend, but it must not become the general datasource abstraction or leak
into protocol packages.

Provider rules:

- Operations are context-aware and bounded.
- Provider-specific identifiers do not leak into protocol packages.
- Only provider-neutral opaque handle IDs cross into protocol packages. The
  daemon-owned LDAP/SQL boundary may read native keys, validates them against
  public credentials, and maps the handles to an in-memory signer. No private
  key or signing capability crosses into protocol or HTTP models.
- Missing required data fails closed.
- Ambiguous data is a distinct error, not a silent fallback.
- Flat-file reload is explicit, serialized, transactional, and unavailable
  while degraded; there is no background watch, retry, or stale serving.
- Memory and flat-file providers share parity and signing-boundary integration
  evidence.

The originator application boundary distinguishes a healthy authoritative
absence from missing data inside an active profile. Exact policy/profile
`not_found` and `inactive` mean local signing is not applicable and produce no
signing result or mutation. Missing, malformed, or inconsistent material after
an active profile was selected remains fail-closed. Ambiguity, datasource
unavailability, and degraded snapshots remain temporary failures; they are
never converted to absence. Concrete runtime generation pinning and degraded
state rules remain authoritative and do not gain a stale fallback.

#### 7.4.1 Offline Datasource Administration

The online daemon is a read-and-sign process. Privileged datasource mutation
belongs to one-shot offline commands under `dkim2d datasource`; it is never a
normal REST/OpenAPI route and is not part of the generated `dkim2ctl`
conformance client.

`cmd/dkim2d/internal/datasourceadmin` owns provider-neutral protected snapshots,
complete candidates, validation, digests, staging, inspection, and activation.
`cmd/dkim2d/internal/domainadmin` owns native domain intent, selector and key
generation, protected operation journals, deterministic DNS export, fresh DNS
proof, and the onboarding state machine. Version-neutral protected snapshot,
candidate-content, validation, and readback primitives do not require an
operation ID. The OpenDKIM migration adapter reuses only those primitives and
retains its existing v2 `PublicationCandidate` and one-shot publisher. A later
v3 migration publisher requires its own stable operation journal and
reconciliation contract.

`cmd/dkim2d/internal/domainruntime` owns the one-shot concrete provider wiring,
three-role protected authority handoff, command-local observation, and bounded
report encoding. `cmd/dkim2d/internal/command` remains a thin Cobra boundary.
Neither package constructs the online Fx graph or changes OpenAPI and
`dkim2ctl` ownership.

An active generation is never delta-mutated. Adding one domain reads and
validates a stable complete current generation `N`, clones every public and
native-key record into a complete higher candidate, adds the new exact domain,
validates the whole candidate through the runtime-owned datasource and signing
invariants, stages and reads it back, proves each DNS key freshly, and activates
only through an exact `expected_current=N` and candidate-digest fence.

Administrative operation journals contain no private key material. Native keys
exist only in bounded in-memory owners and inactive or committed datasource
generations. Versioned metadata separately binds an operation ID, publication
state, and immutable candidate-content digest. The digest excludes lifecycle
state and monotonic `was active` evidence; prepared and staged evidence carry
equal digest bytes. Stage seals a complete candidate as committed and
noncurrent before DNS export. Activation monotonically marks the observed old
current as having been active and then changes the current pointer and active
digest; it never edits candidate content. The runtime recomputes
the content digest before readiness. This is the `dkim2-datasource-v3`
publication contract;
v2 remains readable only as the current source for one forward v3 publication.
Every operation also binds a protected deployment-unique `authority_id` and
canonical provider authority descriptor; every command rejects same-class
backend substitution before I/O.
DNS mutation is outside the initial native onboarding contract. The tool
exports deterministic DNS-03 records through a create-only protected-document
primitive: exact existing bytes are idempotent, foreign existing bytes are a
conflict, and no export path is ever replaced. A racing create is accepted only
after an exact descriptor-native readback proves the installed artifact;
otherwise the outcome is ambiguous and the operator retries the same export.
The workflow requires a fresh configured recursive-resolver-path proof before
activation. This does not claim direct authoritative-server observation or
recursive-cache bypass. Conflicts, serialization failures, assertion failures,
timeouts, uncertain commits, partial generations, changed DNS, and digest
mismatches fail without automatic retry or `--force` and enter explicit
read-only reconciliation when necessary.

The protected journal is atomically replaced while a separate stable sibling
lock file serializes the operation; the replaceable journal inode is never the
lock target. Before the first backend Claim, the same protected operation file
contains a synced internal planning receipt with the random operation identity,
authority, intent, and expected administration revision. Receipt and complete
journal are a closed tagged union; atomic promotion creates the first public
state, `planned`. An ambiguous receipt save permits no backend mutation.
Receipt-based exact owner/revision observation closes Claim, Release, and
promotion crash windows without trusting backend owner evidence by itself. A
prepared content digest is synced before backend Stage. Because private keys
are not escrowed locally, a crash with prepared evidence but no backend
candidate ends that operation and requires a new plan. Versioned SQL upgrade
migrations, rather than edits only to bootstrap DDL, carry deployed v2 schemas
forward before v3 publication is enabled.

Status uses a separate read-only journal opener. It may lock and inspect an
existing protected lock/journal pair while preserving the same ownership,
mode, link, inode, and replacement fences, but it never creates the sibling
lock. Consequently, status of a missing operation leaves the directory exactly
unchanged.

Operation reporting is a closed union. A complete-operation projection always
carries bounded expected and candidate generations plus bounded total, RSA,
and Ed25519 credential counts derived from immutable plan identities. Current
generation has independent explicit presence and appears only after an
authoritative observation or a successful workflow invariant establishes it;
numeric zero never implies presence. Known zero remains explicit for a proven
empty first publication, while failures or reconciliation outcomes without
authoritative current evidence omit the field in both machine and human
output. Full status requires an authoritative current and preserves third-party
values. A receipt projection carries none of those facts and exposes no state,
revision, operation identity, authority, path, selector, DNS content, or
digest. Result invariants bind successful pre-activation current generation to
the expected generation and successful activation current generation to the
candidate. The single exception is a successful `reconcile` that has durably
classified terminal conflict: its Reconcile-specific result path retains the
authoritative observed third-party current, which must differ from both
expected and candidate. The generic success builder never fabricates that
value. Runtime smoke is a separate exact invariant: it is required if and only
if a successful complete workflow is activated and the command is `activate`
or `reconcile`. Thus authoritative activation recovery retains the same
operator duty as direct activation; nonactivated and unrelated results cannot
claim it.

The offline runner injects a mandatory command-scoped local observer into the
real onboarding coordinator. It accepts exactly one valid bounded observation,
retains only a duration bucket and bounded counters, and requires the event to
match the returned workflow or status result before reporting success or a
bounded workflow failure. Missing, duplicate, invalid, or contradictory events
fail closed. The implementation is local and exporter-free: it constructs no
daemon Fx graph, listener, OpenTelemetry exporter, Prometheus registry, or
global telemetry state.

SQL administration uses three pairwise-distinct authorities. Snapshot remains
read-only. Collision inventory deliberately uses the staging authority in one
serializable read-write transaction, obtains the same physical singleton lock
used by Stage and Activate before reading complete candidates, and rechecks the
owner and revision before commit. PostgreSQL exposes fixed-search-path
`SECURITY DEFINER` observe, `FOR UPDATE`, claim, and release primitives; the
MySQL family exposes equivalent fixed `SQL SECURITY DEFINER` procedures.
Snapshot may only observe; stager may observe, physically lock, claim, release,
and stage; activator may observe, physically lock, and activate. None of these
three authorities receives direct singleton-lock table privileges. PostgreSQL
candidate content remains protected by narrow column grants, RLS, and immutable
transition triggers, while MySQL and MariaDB content mutation remains confined
to fixed operation-bound procedures.

SQL activation has one closed lock order: physical administration singleton,
locked current pointer, exact committed candidate root, canonical full-candidate
readback, then current mutation. The shared administrator validates current
metadata before any write: v2 current rows carry no operation or digest
metadata, while v3 current rows carry equal nonzero 32-byte root and pointer
digests plus a valid operation-bound root. The candidate-root lock binds
generation, operation, digest, and administration revision. PostgreSQL exposes
only the exact fixed-search-path `candidate_root_for_update` definer function
to the activator; MySQL and MariaDB expose only
`dkim2_v3_lock_candidate_root`. Missing, malformed, foreign-operation,
changed-digest, or stale-revision evidence conflicts before readback or
mutation. The current update separately compares the old pointer digest, so
neither root locking nor pointer fencing can replace the other.

Current-pointer and candidate-root fences expose protected operation and
digest bytes only through bounded callbacks over detached copies. Their
formatters are constant-redacted and JSON serialization is rejected; no raw
protected getter is part of the administration boundary. Backend absence and
authoritative metadata mismatch are typed conflicts, while backend read,
locking, cancellation, deadline, and generic serialization failures remain
unavailable. PostgreSQL maps SQLSTATE `40001` to conflict only when it is
returned by the locked administration/current fence read of a live activation
transaction with an unexpired context. Deterministic integration-only
contention gates capture both activation transactions' exact physical
connection identities, pause the holder after all ordered reads, and dispatch
the waiter's locked read. A separate disposable privileged observer must then
prove the exact server-side waiter-to-holder edge before release:
`pg_blocking_pids` plus a lock wait for PostgreSQL, Performance Schema data-lock
waits for MySQL 8.4, and InnoDB lock waits for MariaDB 10.11. Only that predicate
supports the observed-contention report claim; the completed race must then
produce one successful activation, one exact conflict, and coherent post-state.
Connection identities remain test-local and never enter output or telemetry.
The gate and observers are excluded from normal builds and change no production
API.

LDAP administration uses distinct snapshot, staging, and activation bind
identities. An administrative authority exists only for an exact canonical
service DN with simple RDNs in the closed sequence `cn`, one or more `ou`, then
one or more `dc`. Attribute descriptors and values are lowercase ASCII; each
value is a 1-to-63-byte letter-digit-hyphen label without a leading or trailing
hyphen. The raw DN must equal that reconstruction byte for byte. OID and
descriptor aliases, case variants, whitespace, escapes, Unicode, multivalued
RDNs, and other attribute types therefore receive no administration authority;
the implementation does not claim schema-free LDAP DN equivalence. A general
runtime or migration connector may still use another syntactically valid bind
DN, but the administrator rejects its invalid authority or pairwise-equal role
authorities during construction, before any LDAP I/O. Each connector owns
clones of its password and trust pool. Raw DNs and derived identities cannot be
formatted or serialized. A deployable
OpenLDAP `set.expand` ACL resolves the captured generation root and grants
content writes only while exact v3 metadata remains `staging`; the broad legacy
v2 publisher is denied v3 writes. After the root is committed, the stager
cannot add, modify, rename, or delete any content. The activator can only mark
the observed old current root as having been active and create or fence
`cn=current`. Empty bootstrap creates current by one atomic Add; established
activation uses critical RFC 4528 on the current entry. Supported OpenLDAP
releases require disposable positive and negative ACL proof.
One revisioned owner field on the DKIM2 base is the persistent LDAP
administration lock. Stage and activation claim it with RFC 4528 before
rechecking inventory/current; a crash blocks other mutations until the same
protected operation is exactly reconciled. Noncurrent v2 roots lack reliable
history evidence and conservatively count against the ceiling. The exact old
v2 current alone may receive the additive monotonic was-active attribute during
the forward v3 activation; no generation-order backfill is inferred.

#### 7.4.2 RNS LDAP Schema Allocation

The LDAP deployment schema uses the RNS Private Enterprise Number `31612`,
registered in the
[IANA Private Enterprise Number registry](https://www.iana.org/assignments/enterprise-numbers/?page=317)
under the enterprise OID root
`1.3.6.1.4.1.31612`. Existing RNS schemas reserve `.1` as the LDAP subtree and
use one application child followed by `.1` for attribute types and `.2` for
object classes. The next unused application child is reserved for DKIM2:

| Purpose | OID |
| --- | --- |
| RNS enterprise root | `1.3.6.1.4.1.31612` |
| RNS LDAP root | `1.3.6.1.4.1.31612.1` |
| DKIM2 schema root | `1.3.6.1.4.1.31612.1.7` |
| DKIM2 attribute types | `1.3.6.1.4.1.31612.1.7.1` |
| DKIM2 object classes | `1.3.6.1.4.1.31612.1.7.2` |

The schema file should be named `rnsdkim2.schema` and declare these symbolic
identifiers:

```text
objectidentifier RNSRoot      1.3.6.1.4.1.31612
objectidentifier RNSLDAP      RNSRoot:1
objectidentifier RNSDKIM2     RNSLDAP:7
objectidentifier RNSDKIM2at   RNSDKIM2:1
objectidentifier RNSDKIM2oc   RNSDKIM2:2
```

The logical LDAP attribute names already defined by
`docs/datasource-ldap-sql-design.md` remain the stable descriptors. Their OIDs
are reserved as follows and must never be reassigned:

| OID | LDAP descriptor |
| --- | --- |
| `RNSDKIM2at:1` | `dkim2SchemaVersion` |
| `RNSDKIM2at:2` | `dkim2Generation` |
| `RNSDKIM2at:3` | `dkim2DatasetState` |
| `RNSDKIM2at:4` | `dkim2HandleID` |
| `RNSDKIM2at:5` | `dkim2ProfileID` |
| `RNSDKIM2at:6` | `dkim2SigningDomain` |
| `RNSDKIM2at:7` | `dkim2RecordStatus` |
| `RNSDKIM2at:8` | `dkim2NotBefore` |
| `RNSDKIM2at:9` | `dkim2NotAfter` |
| `RNSDKIM2at:10` | `dkim2Algorithm` |
| `RNSDKIM2at:11` | `dkim2Selector` |
| `RNSDKIM2at:12` | `dkim2PublicKeySPKI` |
| `RNSDKIM2at:13` | `dkim2TenantID` |
| `RNSDKIM2at:14` | `dkim2ProfileUse` |
| `RNSDKIM2at:15` | `dkim2Rollout` |
| `RNSDKIM2at:16` | `dkim2Compatibility` |
| `RNSDKIM2at:17` | `dkim2FeedbackRouteID` |
| `RNSDKIM2at:18` | `dkim2PrivateKeyPKCS8` |
| `RNSDKIM2at:19` | `dkim2CandidateDigest` |
| `RNSDKIM2at:20` | `dkim2OperationID` |
| `RNSDKIM2at:21` | `dkim2WasActive` |
| `RNSDKIM2at:22` | `dkim2AdminLockOwner` |
| `RNSDKIM2at:23` | `dkim2AdminRevision` |

The first object-class allocation is:

| OID | LDAP descriptor | Logical ownership |
| --- | --- | --- |
| `RNSDKIM2oc:1` | `dkim2Dataset` | Schema version, generation, and closed staging/committed publication state |
| `RNSDKIM2oc:2` | `dkim2Handle` | One opaque handle declaration |
| `RNSDKIM2oc:3` | `dkim2Profile` | One bounded signing profile |
| `RNSDKIM2oc:4` | `dkim2Credential` | One selector, algorithm, public SPKI, and handle binding |
| `RNSDKIM2oc:5` | `dkim2Policy` | One exact tenant, domain, and use policy |
| `RNSDKIM2oc:6` | `dkim2KeyMaterial` | One native private key and its exact generation, policy, handle, algorithm, and public-SPKI binding |
| `RNSDKIM2oc:7` | `dkim2AdministrativeMetadata` | V3 lifecycle/content metadata: operation plus digest and optional monotonic was-active evidence on generation roots, digest only on current, enforced by application validation |
| `RNSDKIM2oc:8` | `dkim2AdministrationLock` | Revisioned same-operation LDAP Stage/Activate serialization on the configured DKIM2 base |

The v2 `dkim2Dataset` class adds only `dkim2WasActive` to its `MAY` set so the
exact old v2 current can receive monotonic lifecycle evidence during forward v3
activation. Existing v2 content/MUST semantics do not change. Noncurrent v2
roots are never backfilled from ordering and remain conservatively outstanding.

The deployable schema owns the exact LDAP syntaxes, matching rules,
`MUST`/`MAY` sets, structural layout, indexes, ACL examples, and reproducible
validation fixtures. Those deployment details preserve the logical mapping and
immutable generation contract. A configured base DN and record DNs are provider
storage mechanics; they are never profile, tenant, policy, or handle identities.

The historical `rnsMSDKIM` object class and its OIDs remain part of the mail
schema. They are not extended or reused for DKIM2 because they can carry raw
private-key material and do not represent immutable generations, complete
profiles, exact tenant/use policies, public SPKI bindings, or opaque handles.

#### 7.4.3 Legacy OpenDKIM Bootstrap Contract

An existing OpenDKIM LDAP deployment may be used as an explicit migration
source, but it is never a second runtime provider contract and is never read as
DKIM2 data. The migration is an out-of-process administrative operation that
creates and validates a new `dkim2-datasource-v2` generation before publication.
The read-only DKIM2 provider performs no legacy lookup, shape inference,
backfill, or read-time conversion.

The secret-safe production inventory captured on 2026-07-28 provides the
initial migration baseline:

- the active source uses the external `DKIM` object class, not `rnsMSDKIM`;
- 176 complete OpenDKIM objects cover 30 distinct lookup domains;
- 88 objects declare RSA and 88 declare Ed25519;
- 60 objects are active and 116 are inactive;
- every domain has exactly one active RSA and one active Ed25519 object;
- all 176 selectors are globally distinct;
- there is no duplicate active `(domain, algorithm)` group;
- 29 domains have three RSA/Ed25519 rotation pairs and one domain has one pair;
- all 176 objects contain a private-key attribute, whose values were neither
  emitted nor retained by the inventory;
- no live `rnsMSDKIM` object exists in that source;
- 174 objects use the same logical domain for lookup, signing, and the
  conventional `@domain` DKIM AUID;
- one active RSA/Ed25519 pair maps a lookup domain to a different, unrelated
  signing domain, with the AUID matching the signing domain.

This is a dated migration-planning snapshot, not a runtime invariant. M22 must
refresh it through the same bounded, read-only, secret-safe inventory immediately
before an approved migration.

Reusable legacy facts map as follows:

| OpenDKIM fact | DKIM2 migration target | Rule |
| --- | --- | --- |
| `associatedDomain` | `dkim2SigningDomain` | Candidate actual signing domain after canonical validation |
| `DKIMDomain` | Policy lookup evidence only | Must equal the canonical signing domain for automatic migration |
| `DKIMSelector` | Canonical legacy source identity plus explicit `dkim2Selector` | Retain exact LDAP spelling internally only for protected lookup; assign a separately validated canonical DKIM2 DNS selector |
| `DKIMKeyType=rsa` | `dkim2Algorithm=rsa-sha256` | Closed exact mapping |
| `DKIMKeyType=ed25519` | `dkim2Algorithm=ed25519-sha256` | Closed exact mapping |
| `DKIMActive=TRUE` | Active-profile candidate | Does not itself authorize rollout or signing |
| `DKIMActive=FALSE` | Disabled-history candidate | Never joins the current active profile |
| `DKIMKey` | Native `dkim2PrivateKeyPKCS8` / `private_key_pkcs8` import | Offline source only; canonical PKCS#8 DER is written to v2 |
| `createTimestamp` / `modifyTimestamp` | Audit evidence | Never inferred as `not_before` or `not_after` |
| `DKIMIdentity` | No DKIM2 field | DKIM AUID semantics must not be mapped to numeric DKIM2 `i=` |

One automatically migrated active domain becomes one complete profile with one
or two credentials. The current dual-algorithm source therefore maps naturally
to one RSA credential followed by one Ed25519 credential. Historical rotation
pairs cannot be appended to that profile because the datasource contract permits
at most two credentials and rejects duplicate algorithms. They remain legacy
history unless an approved migration creates distinct disabled profiles with
new profile identities and explicit validity policy.

The migration must assign facts absent from OpenDKIM explicitly:

- `dkim2SchemaVersion`, `dkim2Generation`, and `dkim2DatasetState`;
- `dkim2TenantID`, `dkim2ProfileID`, and `dkim2ProfileUse`;
- canonical legacy source identities and explicit canonical DKIM2 target
  selectors, while exact LDAP spelling remains inventory-owned lookup state;
- `dkim2HandleID` declarations and their native key-material bindings;
- canonical public SPKI DER derived inside the protected key-import boundary;
- `dkim2Rollout`, `dkim2Compatibility`, and optional feedback-route policy;
- optional validity intervals based on administrative policy, not LDAP
  timestamps.

Handle IDs are new provider-neutral opaque identifiers. They must not be LDAP
DNs, paths, selectors, private-key hashes, database keys, or other
provider-specific locators. The native v2 generation maps each handle ID to an
inert in-memory signing handle. Legacy private keys are imported only inside an
approved offline boundary as canonical PKCS#8 DER; raw key bytes never cross
the library datasource interface or appear in migration output.

Existing cryptographic keys are compatibility candidates, but legacy selectors
are source lookup facts rather than implicit DKIM2 DNS identities. A protected
plan must assign an explicit canonical DKIM2 target selector, even when it
deliberately equals the validated lowercase source selector. Before a profile
becomes active, the migration performs the same fresh DKIM2 DNS publication
check required by signing at
`target-selector._domainkey.signing-domain` and proves that the unique public
DNS key matches the canonical public key derived from the protected signing
handle. It never proves publication at an inferred alias or at the exact-case
legacy source selector.

The legacy source permits a SigningTable lookup domain to differ from the
KeyTable signing domain. The DKIM2 datasource deliberately has no alias,
wildcard, suffix, parent-domain, or cross-domain fallback, and a policy must
reference a profile with the same canonical signing domain. A legacy object
with `DKIMDomain != associatedDomain` is therefore `malformed_data` for
automatic migration. It requires an explicit operator decision that produces
an exact DKIM2 policy or a separately reviewed future architecture change; the
migration must never guess which domain owns the DKIM2 policy.

The bootstrap publication sequence is:

1. Acquire a bounded read-only legacy snapshot over authenticated, verified
   LDAP transport without requesting private-key values for inventory.
2. Validate record completeness, unique selectors, one active record per
   domain and algorithm, exact domain agreement, closed algorithms, and source
   limits.
3. Resolve private keys only inside the protected import phase, validate key
   type and strength, derive canonical public SPKI, and create new opaque
   handle bindings.
4. Perform fresh DNS publication checks for every candidate credential.
5. Require explicit tenant, profile-use, rollout, compatibility, profile-ID,
   handle-ID, and optional validity inputs.
6. Build all metadata, handle, profile, credential, policy, and native
   key-material records under one new nonzero generation.
7. Validate the complete generation through the same constructors, limits,
   cross-reference rules, and immutable indexes used by normal providers.
8. Produce a redacted dry-run report containing only bounded counts and closed
   result classes.
9. Publish `committed` atomically only after public rows and native key material
   agree as one complete datasource generation. The first publication requires the explicit
   canonical zero absence fence: LDAP atomically claims the unique staging
   current DN and activates it with RFC 4528, while PostgreSQL proves every
   datasource table empty in a serializable transaction and uniquely inserts
   the singleton current row. MySQL and MariaDB first lock a permanent
   singleton publication row, then perform the same empty-or-expected fence,
   complete staging validation, commit-state transition, and forward pointer
   update in one serializable transaction. Zero is never a runtime generation, nonempty
   pointerless state fails closed, and concurrent first publishers cannot both
   succeed.

Source absence is `not_found`; duplicate selectors, active
domain/algorithm pairs, metadata, or exact identities are `ambiguous`;
unsupported shapes, domain disagreement, invalid keys, missing explicit
migration facts, and inconsistent references are `malformed_data`; bound
violations are `limit_exceeded`; transport, authorization, or native-key
failures are `unavailable`; context termination remains `cancelled` or
`deadline_exceeded`. No error includes a DN, domain, selector, key, handle,
query, endpoint, credential, or raw backend error.

The concrete LDAP provider belongs in the daemon/service module, for example
under `cmd/dkim2d/internal/datasource/ldap`, and implements only the existing
storage-neutral contracts. The migration command belongs to a command/service
module but remains separate from the read-only provider and from protocol
packages. LDAP client types, records, controls, DNs, and schema helpers must
not enter the root library module, signing, verification, OpenAPI DTOs, Milter
code, or Exim code.

M22 integration evidence must include:

- synthetic legacy fixtures for single- and dual-algorithm active profiles,
  rotation history, the observed cross-domain exception shape, missing keys,
  duplicate selectors, and duplicate active algorithms;
- proof that DKIM AUID values and LDAP timestamps are never mapped to DKIM2
  `i=` or validity fields;
- proof that private-key bytes, DNs, domains, selectors, handles, and backend
  errors are absent from dry-run output, logs, traces, metrics, CLI output, and
  test failures;
- disposable OpenLDAP tests for schema installation, ACLs, paging,
  cancellation, immutable generation publication, partial failure, rollback
  publication under a higher generation, and concurrent migration attempts;
- parity tests proving the migrated dataset resolves identically through
  memory, flat-file, LDAP, and SQL providers;
- signing integration tests proving fresh DNS publication validation occurs
  before the private signing callback and that every migration/provider denial
  has no partial datasource, signature, route, or release side effect.

### 7.5 Replay Store Model

The first daemon release includes storage-backed replay detection as an
explicit policy feature. This goes beyond the message-local chain and envelope
checks by remembering bounded replay keys for a configurable retention window.
Replay stores remain separate from the M11 signing-profile datasource
abstraction.

Replay storage requirements:

- Open-source storage backend.
- Atomic first-seen insertion.
- TTL or expiration without full-table scans.
- High write throughput with low latency.
- Horizontal scalability for large mail operations.
- Explicit retention configuration.
- Privacy-preserving keys and values.
- No raw message bodies, raw recipients, private keys, tokens, or protected
  configuration values in the store.
- Bounded typed failures for unavailable, indeterminate, inconsistent,
  misconfigured, and other closed error outcomes, with degradation represented
  separately as store state.

Replay detection is local delivery policy (Draft-09 Section 15.1), layered
over the stateless DKIM2 validity result: a detected replay makes the
`AuthenticationResult` `FAIL` with `duplicate_message_without_exploded` while
the underlying `VerifyResult` stays `PASS`. Only messages carrying more than
one DKIM2-Signature are counted, because the Section 15.1 concern is copies
re-sent by an intermediary; a message carrying only the originator's `i=1`
signature is a direct delivery and reports replay class `not_eligible` without
touching the store. `not_checked` stays reserved for results that did not reach
PASS/accept, so a daemon that skipped replay after PASS remains detectable. An authenticated `exploded` flag on any signature in the
chain marks repeated copies as expected.

Replay key material is one message-wide fixed-size SHA-256 projection of the
authenticated `m=1` Message-Instance hash declarations: the SHA-256
header-hash and body-hash pair, or the SHA-512 pair only when no SHA-256 pair
exists. Every copy of one original carries byte-identical `m=1` declarations,
so the identity needs neither the reconstructed origin bytes nor an available
body; a `"b":null` Recipe therefore no longer makes the identity unavailable.
The local equality is deliberately finer than the body-only prose of Section
15.1, which would merge distinct originals that share a body. A SHA-512-only
origin never groups with a mixed-algorithm origin. Current recipients, terminal
signatures, routes, and later instances are deliberately not identity inputs.
The projection is framed as `dkim2-replay-origin-declaration-v1`; the
deployment HMAC frame is `dkim2-replay-v2` and reports algorithm
`dkim2-replay-hmac-sha256-v2`. DSN propagation coordinates use the same
projection regardless of replay eligibility.

The draft identifier is a length-delimited field of the replay HMAC frame, so
keys of different drafts never collide under one epoch and secret. A draft
upgrade therefore runs in place with the same epoch and secret: previous-draft
records are not consulted and expire by TTL, and the resulting loss of replay
continuity is bounded by configured retention. Drain-only transitions are
reserved for secret or epoch rotation that must keep replay continuity. The
68-byte storage key, `dkim2:replay:v1:*` ACL namespace, storage privileges, and
provider ownership do not change.

Sender identities, `Message-ID`, selectors, signer nonces, raw recipients, and
other creator-private facts are not replay-key inputs.

The replay store must be separated from the protocol library. The library
defines replay-check interfaces and result types; `dkim2d` wires concrete
storage providers and local policy.

The default production replay backend is a Redis-compatible server: Redis
7.0 or later, or Valkey 7.2 or later. It gives the reference implementation
open-source server choices, low-latency key-value operations, native expiry,
and an atomic first-seen operation shaped like
`SET replay-key replay-value NX GET PX retention-milliseconds`. The
implementation must not treat Redis or Valkey as a protocol dependency. It is
the production provider behind a replay-store interface.

Replay provider set:

- `memory`: deterministic test and example provider.
- `redis`: default production provider in
  `cmd/dkim2d/internal/replay/redisstore`, built on go-redis v9, for
  standalone, Sentinel, and cluster topologies. It replaced the earlier
  standalone-only `valkey` provider, whose configuration is refused with
  migration guidance.
- `disabled`: explicit disabled provider for deployments that choose not to run
  replay detection.

Future providers may include PostgreSQL, LDAP-adjacent operational stores,
Cassandra-compatible stores, or other open-source backends. Adding a provider
must not change protocol packages, public result semantics, OpenAPI response
contracts, or Milter adapter behavior.

The replay-store interface should model intent, not Redis commands:

```go
type ReplayStore interface {
    CheckAndRemember(ctx context.Context, key ReplayKey, retention ReplayRetention) (ReplayCheck, error)
}
```

`ReplayCheck` is success-only and distinguishes exactly first-seen, replayed,
and explicitly disabled outcomes. Unavailable, indeterminate, inconsistent,
misconfigured, limit, context, closed, and invariant outcomes are typed
failures; degraded is separate store state. Local policy decides how successful
checks, typed failures, and store state map to accept, reject, tempfail, or
observe-only behavior.

Redis provider design notes:

- Every operation touches exactly one key, so cluster slot routing, Sentinel
  failover, and `MOVED`/`ASK` redirects need no cross-slot coordination. The
  lease-takeover compare-and-set is a single-key Lua script.
- The client may retry and re-route. Every write therefore embeds a
  per-operation `crypto/rand` nonce in its value (`v2:<nonce>`,
  `pending:<expiry-ms>:<nonce>`) and returns the previous value, so a retried
  attempt that finds its own value proves its own earlier commit instead of
  reporting a replay. When no attempt can be proven, the outcome stays
  `indeterminate`. The library owns this value grammar, including the legacy
  nonce-free forms that remain readable.
- Readiness follows a `PING` health probe and startup checks (version floor,
  `noeviction` on every primary) instead of an audited authority; persistence
  and replication remain operator responsibilities, documented in
  `docs/replay-store-redis.md`.
- Prefer privacy-preserving digest keys with a stable namespace prefix and
  algorithm/version marker; an optional operator key prefix supports shared
  instances.
- Store only bounded metadata needed for diagnosis and policy, never raw
  messages, raw recipient addresses, private keys, bearer tokens, or protected
  configuration.
- Treat asynchronous replication and failover windows as operational risk, not
  protocol failure. Strict deployments may choose stronger local write-safety
  settings or fail closed when the replay store is degraded.

### Optional outgoing interoperability diagnostics

The daemon may append one `X-DKIM2-Info` field to successful sign, ordinary
revision, and locally generated DSN action plans when
`signing.interop_info.enabled` is true (default false). This local policy
uses the newly generated signature's domain and algorithms; fixed metadata
stamps the behavior date (draft-gondwana-dkim2-debug-header-02) and identifies Draft-09, `github.com/croessner/dkim2`, and `dkim2d`.
The existing Draft-09 Section 4 exclusion of `X-` fields applies unchanged.
Metadata never becomes authentication evidence or a protocol input. Prior
informational fields remain byte-preserved. The API and adapters accept at
most one trailing info action, only on successful outgoing plans. Batch and
received-DSN propagation contracts are unchanged. See the daemon README for
configuration and coordinated-upgrade requirements.

## 8. Milter Adapter Design

The first Milter should be operational glue, not the reference engine.

Flow:

```text
connect
helo
envfrom
envrcpt
header*
eoh
body*
eom
  -> build service request
  -> POST /v1/process
  -> apply actions
  -> accept/reject/tempfail
close
```

At EOM, the adapter should have:

- SMTP envelope sender.
- SMTP recipients.
- Peer IP and HELO.
- Header fields in observed order.
- Body bytes.
- Milter capability and fidelity metadata for local diagnostics.

The adapter must send raw RFC 5322 input to `dkim2d`. The daemon API does not
define a structured Milter-specific message representation. If a Milter
implementation reconstructs RFC 5322 bytes from callbacks, that fidelity
limitation belongs to the adapter's diagnostics and tests, not to a second
daemon input model. If the adapter cannot provide an acceptable raw RFC 5322
message for DKIM2 processing, it should fail closed or tempfail according to
explicit local policy.

Operational defaults:

- Short HTTP timeout, for example 2 seconds initially.
- Fail-closed or tempfail is the secure reference default for service errors,
  invalid daemon responses, unacceptable raw-message fidelity, and ambiguous
  DKIM2 processing state.
- Fail-open may exist only as an explicit deployment or pilot-mode
  configuration. It must be visible in effective config, logs, metrics, and
  operational documentation.
- Request body size limits.
- No message body logging.
- Structured reason codes for SMTP replies.
- Metrics for pass/fail/tempfail/timeout/action counts.

## 9. Exim Adapter Design

Exim integration is a separate MTA adapter path. It should not depend on the
Milter adapter, and it should not introduce Exim-specific message structures
into the DKIM2 protocol library or the daemon API.

The preferred inbound path is an Exim `local_scan()` adapter. That hook runs
after message reception and ACL processing, just before Exim accepts the
message. At that point the adapter can collect Exim's observed header chain,
the body file descriptor, SMTP or local-submission metadata, envelope sender,
recipients, peer address, and HELO state, then submit a `POST /v1/process`
request to `dkim2d`.

The preferred outbound signing or revision path is an Exim `transport_filter`
helper. Exim passes the complete message to the filter on standard input at
transport time and uses the filter output as the transformed message. This path
is suitable for message rewriting actions, but transport-filter failures should
map to delivery deferral rather than late policy rejection.

Exim adapter action support should be declared explicitly:

- `accept`, `reject`, and `tempfail` map to `local_scan()` return decisions.
- `add_header` is supported when Exim can safely add the field at the relevant
  hook point.
- `delete_header` and `change_header` require explicit Exim hook support and
  tests for deleted, rewritten, duplicate, and folded fields.
- `replace_body` is not a default `local_scan()` action. It belongs to the
  transport-filter path or another explicitly designed full-message rewrite
  path.
- `quarantine`, `freeze`, or queue-only behavior are local-policy extensions
  and must remain visibly configured.

Exim fidelity metadata is mandatory. Exim stores and processes messages in its
own internal representation and may normalize line endings or apply receive-time
fixups before adapter code observes the message. The Exim adapter must record
whether the daemon input came from Exim's observed header/body state, a
transport-filter stream, or another source. Any LF/CRLF conversion,
receive-time header fixup, deleted-header handling, recipient batching, or
transport-time rewrite limitation belongs to adapter diagnostics and tests, not
to a second daemon message model.

The Exim adapter compatibility matrix is refreshed for each DKIM2 release. It
includes the current upstream Exim release and the Exim package versions
shipped by the most widely deployed server distributions that published a new
LTS, stable, or enterprise long-term release within the previous 12 months,
provided Exim is shipped in that distribution's official supported package
repositories. Distribution security-update package revisions count as the
tested baseline; unsupported third-party repositories, PPAs, COPR/EPEL-style
extras, and vendor-unmaintained packages do not define support targets.

Compatibility evidence should be recorded with dates and package versions. For
the 2026-07-03 planning baseline, the first expected distribution baselines are
Ubuntu 26.04 LTS `exim4 4.99.1-1ubuntu1.3` and Debian 13 stable
`exim4 4.98.2-1+deb13u3`. Older still-supported distribution releases may be
used as optional smoke targets, but they do not define the default support floor
unless a release plan names them explicitly.

The historical five-row evidence is Draft-04 evidence and cannot qualify the
Draft-09 candidate. Until a fresh separately authorized five-row Linux run is
bound to unchanged Draft-09 candidate bytes, the active capability token is
`unqualified_draft11`; portable and otherwise-full conformance run without
imported Exim evidence and reject any stale qualification claim.

## 10. Verification Flow

Inbound verification should follow the draft order closely:

1. Parse raw message.
2. If both DKIM2 protocol field families are absent, classify verification as
   not applicable and stop without DNS, policy, replay, or DKIM2 action-plan
   work. A Milter trust boundary still removes forged local
   `Authentication-Results` fields as required by RFC 8601.
3. Extract and validate every present DKIM2 header field.
4. Validate Message-Instance numbering.
5. Validate DKIM2-Signature numbering.
6. Check the latest signature against the current SMTP envelope.
7. Check timestamp policy.
8. Resolve public keys for required signatures.
9. Verify signatures over canonical DKIM2 protocol fields.
10. Validate current body and header hashes.
11. Apply recipes where requested to reconstruct previous instances.
12. Validate previous instance hashes.
13. Check chain-of-custody relationships.
14. Evaluate flags such as `feedback`, `feedhere`, and `exploded`; the removed
    Draft-06 `donotmodify` and `donotexplode` spellings are inert.
15. Produce protocol findings.
16. Apply local policy.
17. Produce an action plan.

A non-origin Message-Instance with no Recipe is a valid unchanged-state
transition under Draft-09. Verification compares the unchanged canonical state
against every supported tuple in the preceding instance and continues only on
complete agreement; an invalid or present malformed Recipe remains a distinct
PERMERROR.

The implementation should support partial verification modes for debugging, but
the default inbound mode should verify the latest signature and current message
hashes before accepting the message.

## 11. Signing and Revising Flow

Outbound signing:

1. Assess whether the non-null SMTP reverse-path provides one supported exact
   local signing domain and whether the complete valid envelope fits the
   current signing boundary. Address literals and unsupported non-null
   SMTPUTF8 envelopes are not applicable. The originator Milter fails every
   null sender closed before daemon I/O until it has an adapter-qualified DSN
   evidence gate; the daemon's separate DSN route is not a Milter fallback.
2. Resolve the exact authoritative policy and profile. `not_found` or
   `inactive` is a mutation-free local no-op; ambiguity and unavailability fail
   temporarily, while malformed active configuration fails permanently.
3. Parse or receive a controlled message representation.
4. Compute current body hash.
5. Compute current header hash.
6. Add `Message-Instance: m=1` when needed.
7. Build `DKIM2-Signature: i=1`.
8. Include current SMTP envelope in `mf=` and `rt=`.
9. Resolve the configured private key and selector.
10. Canonicalize DKIM2 protocol fields for signing.
11. Insert signature values.

The daemon supports outgoing delivery-status signing only through its Postfix-
exclusive request, separately protected capability, and `delivery_status`
policy use. Possession of that non-reusable route capability is the server-side
attestation that the Postfix-only adapter received exact `bounce` origin from
`{postfix_internal_origin}`. The request carries no caller-selected fidelity. The embedded
object has no independently observed original envelope: its dedicated verifier
marks that one check not applicable and still authenticates cryptography,
available hashes, timestamp, custody, `d=`, `mf=`, and `rt=`. The outer DSN
recipient must equal authenticated `mf=`, and the delivery-status domain is
derived only from authenticated `d=` after verification. At least one RFC 3464 original or
final recipient must match authenticated `rt=`. A generic reconstructed Milter
message remains insufficient. Generic library DSNs keep strict RFC 3464 field
order and no-folding admission. Only the Postfix-exclusive route may also
consume the current bounce(8) ordering of `Original-Envelope-Id`, its
`X-<mail-name>-Queue-ID`/`Sender` extensions, `Arrival-Date`,
`Final-Recipient`, and `Original-Recipient`, plus bounded folding of
`Remote-MTA` and `Diagnostic-Code`; arbitrary extensions, reordering, and
folding remain invalid. The Postfix bounce wire-profile constructor is an
explicit trusted-adapter boundary: daemon code selects it only after
authentication of the dedicated route capability; no API body field can
enable it. Generic library and Exim paths remain strict, and no generic HTTP
DSN route exists. The originator Milter rejects null senders by default and
cannot use the daemon DSN route as a fallback. Only the explicit trusted-route
opt-in (`signing.null_sender: header_from` in the Milter and
`signing.policy.originator.null_sender: header_from` in the daemon) signs a
null reverse path as an ordinary originator signature with `mf=<>`, bound to
the single RFC 5322 From mailbox domain and never applied to a message carrying
DKIM2 protocol fields or to an RFC 3464 delivery-status report; it is meant for
automatic replies and disposition notifications from internal egress routes and must never be
enabled for an inbound or MX-facing Milter.

Revision signing:

1. Parse incoming message.
2. Determine whether body or relevant headers changed.
3. Generate a recipe from the new state back to the previous state.
4. Compute new hashes.
5. Add a new `Message-Instance`.
6. Add a new `DKIM2-Signature`.
7. Ensure chain-of-custody continuity.

The reference implementation must generate and apply draft-conformant recipes.
Generated recipes may be conservative and are not required to be minimal. Later
revisions can optimize recipe size without changing verification semantics.

### 11.1 Delivery-Status Reception and Propagation

Received DSNs and DSN propagation are specified in
`docs/specs/implementation/delivery-status-propagation.md` and implemented as
an M26 candidate: the library evaluation and rebuild, the daemon projection
and propagation route, the `cmd/dkim2-dsn-propagator` adapter, the generated
artifacts, and the operator and qualification evidence all exist. Independent
final closeout review remains separate. The architecture decisions are:

1. A DKIM2-signed inbound null-sender `multipart/report` is first verified as
   an ordinary message. Only then does `/v1/process` evaluate it as a DSN
   under Draft-09 Section 16.4: RFC 6522 structure, embedded-original
   verification, local-hop identity, outer-signer alignment with the local
   hop's `rt=`, RFC 3464 recipient linkage, and failure class. The result is
   a closed read-only `delivery_status` projection. It can never authorize
   signing.
2. "Local" is datasource authority over the signing domain, never an
   address in `mf=`: the tenant holds an active signing profile of any use
   for it. The local hop is a run: the completion signature plus every `nd=`
   or same-tenant imaginary-hop signature this system added before it, as
   Section 10.7 and Section 12.3 describe. Section 16.3 requires the whole
   run to be removed. A previous hop that is itself an `nd=` signature is an
   unsupported chain, not an approximation.
3. Propagation is a separate daemon route with its own capability, a
   two-phase replay coordinate that is reserved on propagation and committed
   after re-injection, and its own response and disposition types. The
   rebuild descends the run through the existing
   history coordinator and recipe applier, verifies the previous hop's
   signature over the reconstructed state before its `mf=` may become a
   recipient, degrades to `text/rfc822-headers` when the body cannot be
   reconstructed, regenerates the machine and human report parts from closed
   templates without destination-specific data, and signs a new
   single-instance, single-signature DSN with `mf=<>` addressed to the
   previous hop's `mf=`. Only `Action: failed` reports propagate.
4. The propagation signing domain is the canonical `d=` of the removed,
   verified completion signature. The outgoing DSN authority, which derives
   the domain from the embedded highest `d=`, does not apply and is not
   reachable through the propagation capability. Forwarding domains therefore
   need a `delivery_status` profile.
5. The transport component is an MTA-neutral adapter, not a Milter: it
   receives the DSN from the MTA over LMTP, calls the daemon, and re-submits
   the rebuilt DSN with a null reverse path to a trusted, Milter-free listener.
   It acknowledges to the MTA only after re-injection succeeded and the
   coordinate was committed, giving at-least-once delivery in which a failed
   re-injection is retried rather than discarded. No MTA patch is
   required; the Postfix `{postfix_internal_origin}` enum remains the authority
   for locally generated bounces only.
6. Propagation terminates structurally at `i=1`, at a null previous sender,
   at a non-failure report, at an unsupported chain, at a non-reconstructable
   state, and at a DSN whose propagation coordinate is already committed; the
   adapter cannot choose a recipient, and the daemon cannot choose a domain.

## 12. Security Architecture

### 12.1 Input Limits

Default limits should exist before public use:

- Maximum request body size.
- Maximum raw message size.
- Maximum header block size.
- Maximum number of headers.
- Maximum single header field length.
- Maximum body line count used for raw-message and recipe indexing.
- Maximum body line length used for recipe indexing.
- Maximum number of recipients in `rt=`.
- Maximum decoded recipe size.
- Maximum reconstructed message size.
- Maximum DNS lookups per message.

Limits should be configurable, but unsafe values should require explicit config.

### 12.2 Cryptography

Crypto code should wrap standard, audited Go libraries.

Rules:

- Use `crypto/rsa`, `crypto/ed25519`, and `crypto/mldsa`.
- Implement SHA-256 and SHA-512 for Message-Instance body and header hashes.
  RSA-SHA256 and Ed25519-SHA256 signature inputs continue to use SHA-256;
  pure ML-DSA-44 signs the Section 12.8 input itself (no HashML-DSA).
- Verifiers and signers implement the three Draft-09 Section 3 algorithms
  `rsa-sha256`, `ed25519-sha256`, and `mldsa44`. The Draft-07 composite
  `mldsa44-ed25519-sha512` that Draft-08 replaced stays an unknown algorithm
  (`DKIM2-ISSUE-0019`, superseded by the baseline).
- `internal/cryptodkim2` is the single owner of the message
  representative (`MessageRepresentative`: the SHA-256 digest for the
  classical algorithms, the complete input for `mldsa44`), of the
  `mldsa44` context string `DKIM2` (`MLDSA44SignerOptions`), of exact key and
  signature sizes, of the per-algorithm signature caps (1024 octets for RSA,
  64 for Ed25519, 2420 for ML-DSA-44), and of the ML-DSA runtime guard
  (`MLDSA44Available`). A binary built against the FIPS 140-3 Go
  Cryptographic Module v1.0.0, which has no ML-DSA, fails closed: verifier
  policy validation, `mldsa44` credentials, and `dkim2d` startup refuse it.
- RSA signing keys must have at least 2048 bits
  (`cryptodkim2.MinSigningRSABits`); verification accepts 1024 to 8192.
- A signing profile holds at most one credential per algorithm (at most
  three) with selectors distinct across every `s=` group. The signer fixes
  the layout before any value is computed: the classical credentials form
  one `sig-all` group and an `mldsa44` credential is a separate `sig-any`
  alternative (`rsa,ed25519 | mldsa44`); every signature covers the same
  unsigned field rendered from that layout. The signer hands the
  `PrivateKeySigner` callback the per-algorithm message representative; the
  library still never holds private keys. Production ML-DSA signing uses the
  hedged `crypto/mldsa` `Sign`, never `SignDeterministic`.
- In `dkim2d`, `cmd/dkim2d/internal/signingstore` is the single custody key
  codec for all three algorithms: PKCS#8 parsing (seed-only form for
  ML-DSA-44) and canonical re-encoding, public SPKI derivation, key
  generation for onboarding and rotation, signing, and best-effort clearing.
  Datasource mappers and administration admit algorithms only through
  `provider.ParseAlgorithm`, so a stored composite credential is malformed
  data.
- Accept and preserve syntactically valid unknown algorithm tokens at protocol
  parsing boundaries for draft forward compatibility, but never execute them.
  Ignore unknown Message-Instance hash tuples only as the active draft permits,
  require at least one supported tuple, and aggregate unknown signature
  algorithms as unsupported. Reject configuring an unknown cryptographic
  implementation unless it is explicitly enabled for experimental draft work.
- Validate RSA key size policy.
- Keep private keys behind interfaces.
- Avoid logging private-key paths if they reveal tenant data.
- Support key rotation by selector.

### 12.3 DNS

DNS resolver behavior must distinguish:

- Temporary lookup failure.
- Authoritative NXDOMAIN or NODATA missing state.
- Multiple TXT records as fail-closed ambiguity.
- Malformed record.
- Revoked key.
- Unsupported key type.
- Algorithm mismatch.
- Permanent transport and provider-contract failure.

TXT character-string chunks are concatenated within one RR without added
whitespace; RR boundaries are never concatenated. RSA records accept either
PKCS#1 `RSAPublicKey` or X.509 `SubjectPublicKeyInfo` public DER as an explicit
interoperability allowance. Both representations retain the same RSA structural
and cryptographic policy checks; other key containers remain invalid. Ed25519
records contain exactly 32 raw public bytes, and `k=mldsa44` records exactly
1312 raw ML-DSA-44 public bytes. Every other key type, including the removed
Draft-07 composite `k=mldsa44-ed25519-sha512`, is an unsupported key type. The resolver
supports context cancellation, bounded TTL/LRU caching, bounded coalescing, and
non-blocking saturation. DNSSEC remains diagnostic-only and does not alter
verification or cache behavior.

### 12.4 Error Handling

Errors should be typed:

- `TEMPERROR`
- `PERMERROR`
- `FAIL`
- `POLICY`
- `INTERNAL`

The wire API can include human text, but tests should assert structured codes.

### 12.5 Logging

Default logging follows the tiered telemetry allowlist in Section 7.3. Default
logs should include:

- Message size bucket.
- Draft version.
- Result code.
- Verdict.
- Reason class.
- Algorithm family.
- Policy mode.
- Datasource result class.
- Replay state.
- Duration.
- Error code.
- For the local Milter only, the bounded processed-domain role, list, exact
  distinct count, and truncation state.

Default logs should not include:

- Full raw messages.
- Full body content.
- Raw header values.
- Unbounded domain sets or domains outside the local Milter's validated
  processed-domain projection.
- Raw selectors.
- Raw sender or recipient local parts.
- Raw message IDs.
- Private keys.
- Nonces unless explicitly configured.
- Large header values unless redacted.

Debug logs may include deployment-local keyed hashes for selected identity-like
values only when the corresponding debug module is explicitly enabled. Prometheus
labels must never include raw or hashed identity values.

## 13. Testing Strategy

### 13.1 Unit Tests

Every package should have table-driven unit tests. Priority areas:

- Header parsing.
- Line ending normalization.
- Header canonicalization.
- Body canonicalization.
- Hash calculation.
- Base64 parsing and formatting.
- DKIM2 tag parsing.
- Sequence gap detection.
- Timestamp checks.
- Signature input construction.
- DNS key record parsing.
- Recipe apply and generate.

### 13.2 Golden Tests

Golden vectors should store:

- Raw input message.
- SMTP envelope.
- Expected canonical header hash input.
- Expected canonical body hash input.
- Expected Message-Instance field.
- Expected DKIM2-Signature input.
- Expected verification result.

Golden files must name the draft version they target.

### 13.3 Fuzz Tests

Fuzz targets:

- Raw message parser.
- Tag-value parser.
- Message-Instance parser.
- DKIM2-Signature parser.
- Recipe JSON parser.
- Recipe application.
- DNS key record parser.

Fuzzing goals:

- No panics.
- No unbounded memory growth.
- No illegal UTF-8 assumptions in byte-oriented paths.
- Deterministic error classification.

### 13.4 Integration Tests

Integration layers:

- Core library only with static resolver.
- HTTP/JSON daemon with synthetic requests.
- OpenAPI-generated client against `dkim2d`.
- Milter adapter against a test MTA.
- Exim adapter against supported `local_scan()` and `transport_filter`
  baselines from the release compatibility matrix.
- End-to-end signing and verification through SMTP.

The first public confidence point should be vector-driven core verification,
not Milter or Exim adapter success.

### 13.5 Security Tests

Security regression cases:

- Oversized message.
- Header injection attempt.
- Malformed base64.
- Multiple DKIM2 DNS records.
- Revoked key.
- Algorithm mismatch.
- Recipe expansion bomb.
- Very high `m=` or `i=` value.
- Duplicate required tags.
- Unknown extension tags.
- Expired timestamp.
- Envelope mismatch.
- Multiple recipient replay attempt.
- Datasource ambiguity or missing signing profile.
- Secret-bearing values rejected from logs, traces, metrics, REST, CLI, and
  test output.
- Prometheus forbidden labels rejected before registration or observation.
- OpenTelemetry attributes reject raw messages, raw recipients, raw errors,
  raw datasource queries, and protected values.

### 13.6 Reproducer and Unit-Driven Development

Bug fixes should start with a meaningful failing reproducer whenever practical.
The preferred shape depends on the defect:

- Unit test for parser, canonicalization, recipe, signature, policy, or
  datasource defects.
- Golden vector for draft-level protocol behavior.
- OpenAPI request fixture for daemon contract behavior.
- CLI/test-client workflow for generated-client regressions.
- Milter or SMTP public-socket test for adapter fidelity.

The reproducer should remain as regression coverage unless it is inherently
environment-only or brittle.

Core protocol work should be unit-driven. Write focused unit tests before
production code when the behavior can be exercised cleanly without external
services.

## 14. Development Quality Gates

The active compiler contract is exact Go 1.27.5 without Go experiments; no
code uses `runtime/secret`, so `GOEXPERIMENT` stays unset. Historical delivery
entries below retain their original compiler identity and do not define an
additional supported lane.

Recommended local gates:

```text
go test ./...
go test ./cmd/dkim2d/...
go test ./cmd/dkim2-milter/...
go test ./cmd/dkim2ctl/...
go test -race ./...
go vet ./...
go vet ./cmd/dkim2d/...
go vet ./cmd/dkim2-milter/...
go vet ./cmd/dkim2ctl/...
govulncheck ./...
govulncheck ./cmd/dkim2d/...
govulncheck ./cmd/dkim2-milter/...
govulncheck ./cmd/dkim2ctl/...
golangci-lint run ./... ./cmd/dkim2d/... ./cmd/dkim2-milter/... ./cmd/dkim2ctl/...
make check-openapi
make fmt
```

The canonical local command should become:

```text
make guardrails
```

`make guardrails` should cover formatting, `go vet`, `golangci-lint`, unit
tests, race tests, OpenAPI stale-output checks, and vulnerability checks as the
corresponding targets become available.

CI should eventually include:

- Linux amd64.
- Linux arm64.
- macOS for development parity.
- Race tests.
- Fuzz smoke tests.
- Static analysis.
- Coverage report.
- Vector compatibility report.

Real Postfix and Exim E2E qualification is intentionally operator-invoked
rather than a per-change GitHub Actions gate. The repository keeps explicit
Make targets for those adapters while ordinary CI relies on adapter unit tests,
portable builds, and protocol conformance.

## 15. Milestones and Rough Implementation Estimate

These estimates assume one very capable GPT-5.5-extra-high style coding agent
working with an experienced human reviewer and clear draft interpretation. They
are intentionally rough. One agent-day means a focused implementation day for
the AI agent including local tests, guardrails, and concise documentation, but
not long human review pauses, external standards discussion, or waiting on
interoperability partners.

The first committed planning estimate was deliberately conservative. After
measured sequential prompt-pack execution for M1 through M4, the coding-speed
baseline is much faster than originally assumed:

- M1 raw message model: 24m04s measured productive implementation time.
- M2 DKIM2 tag parsers: 44m17s measured productive implementation time.
- M3 canonicalization and hashes: 36m39s measured productive implementation
  time.
- M4 static-key signature verification: 50m20s measured productive
  implementation time, or 1h02m45s including spec and prompt-pack preparation.

M1 through M4 total 2h35m20s of measured productive implementation time. This
is enough evidence to replace the original day-scale estimates with
hour-scale estimates for library-internal slices. Adapter, daemon, DNS,
Milter, datasource, recipe, security-hardening, and interop milestones remain
less certain because they introduce external contracts, runtime behavior, or
draft-ambiguity risk not yet exercised by M1 through M4.

The estimates below remain reference-implementation estimates, not quick
prototype estimates. They include meaningful unit tests, negative tests,
security review, generated-code discipline, and enough documentation for later
maintainers to understand why behavior exists.

| Milestone | Scope | Calibrated agent work | Review and stabilization risk |
| --- | --- | ---: | --- |
| M0 - Project foundation | `go.work` repository structure, standalone library module, adapter modules, architecture document, AGENTS/POLICY, repo-local skills, Makefile guardrails, golangci-lint baseline, OpenAPI location, draft baseline | 2 to 4 hours | Low |
| M1 - Raw message model | RFC 5322 raw parser, header/body model, CRLF policy, immutable message representation, parser unit tests, malformed input tests | measured 24m04s; future similar slice 30 to 90 minutes | Medium |
| M2 - DKIM2 tag parsers | Message-Instance parser, DKIM2-Signature parser, strict tag-value handling, base64 behavior, structured errors, duplicate/unknown tag tests | measured 44m17s; future similar slice 45 to 120 minutes | Medium |
| M3 - Canonicalization and hashes | Header hash input, body hash input, signature input canonicalization, golden tests, byte-level debug helpers | measured 36m39s; future similar slice 45 to 120 minutes | High |
| M4 - Static-key signature verification | RSA-SHA256 and Ed25519-SHA256 verification with injected static keys, multi-signature behavior, timestamp checks, envelope checks, negative crypto vectors | measured 50m20s productive, 1h02m45s with spec/prompt prep; future similar slice 1 to 2 hours | High |
| M5 - MVP core verification | Library-only vertical slice: parse raw message, parse DKIM2 headers, validate numbering, canonicalize, hash, verify current Message-Instance and latest DKIM2-Signature with static keys, produce structured result, golden vectors, fuzz seeds, guardrails | 1 to 3 hours | High |
| M6 - DNS key resolver | TXT lookup, key record parser, resolver interface, fake resolver, key validation, cache policy, TEMPERROR/PERMERROR split, DNS failure tests | measured 3h11m08s; future similar slice 3 to 6 hours | Medium |
| M7 - Policy engine | Strict/permissive/testing modes, `donotmodify`, `donotexplode`, feedback flags, local decision model, action plan, policy/result separation tests | measured 2h35m33s prompt wall-clock, 2h42m32s elapsed; future similar slice 2 to 4 hours | Medium |
| M8 - Recipe application | Completed: strict JSON recipe parser, bounded immutable reconstruction, null-body state, previous-instance hash validation, resource abuse/fuzz/race tests, and draft-04 golden fixture | Exact total unavailable; retained prompt spans are recorded in the ignored timing ledger referenced by the durable M8 spec without inferring missing starts | High; completed with independent normative and architecture review |
| M9 - Recipe generation | Completed: deterministic inverse header/body planning, non-minimal compact decoded JSON, explicit policies, strict self-proof, and draft-versioned golden/fuzz/abuse/race/privacy evidence | Retained exact seven-slice prompt spans are recorded in the ignored timing ledger; active engineering time was not separately tracked | High; completed with independent normative and architecture review |
| M10 - Signing and revising | Completed: sealed revision verification, Message-Instance and DKIM2-Signature generation, opaque private-key callbacks, shared custody continuity, authority-bound fanout/release, next-domain transitions, public facade, and signing vectors | Retained exact prompt spans are recorded in the ignored timing ledger; missing starts remain unavailable rather than inferred | High; completed with independent normative and architecture review |
| M11 - Datasource abstraction and general providers | Completed: exact storage-neutral profile/policy contracts, immutable memory provider, confined flat-file provider with atomic fail-closed reload, opaque-handle signing bridge, LDAP/SQL design contracts, and parity/fuzz/race/privacy/dependency evidence | Exact nine-prompt wall-clock ledger is recorded in the ignored prompt pack; active engineering time was not separately tracked | High; completed with independent normative and architecture review |
| M12 - Replay store and Valkey provider | Completed: storage-neutral replay contracts, versioned privacy-preserving identities, bounded memory and disabled providers, exact Valkey first-seen behavior, fail-closed lifecycle and authority checks, and parity/fuzz/race/privacy/integration evidence | measured 8h47m27s before terminal closeout review; active engineering time was not separately retained for all prompts | High; completed with independent normative, security, architecture, and implementation review |
| M13 - OpenAPI daemon foundation | Implemented: `dkim2d` Cobra/Viper configuration, typed validation, Fx composition, generated OpenAPI server boundary, health/readiness/process/sign/revise routes, request limits, and structured errors | original estimate 4 to 10 hours; historical | High; completed with generated-contract and boundary evidence |
| M14 - OpenAPI test client | Implemented: generated-client `dkim2ctl`, fixture runner, bounded output, daemon smoke tests, negative request fixtures, capability authentication, and reproducible diagnostics | original estimate 2 to 5 hours; historical | Medium; completed with generated-client evidence |
| M15 - Observability foundation | Implemented: central `slog`, OpenTelemetry, Prometheus, low-cardinality label policy, secret-safe attributes, metrics endpoint, redaction, lifecycle, and abuse tests | original estimate 3 to 8 hours; historical | High; completed with privacy and cardinality evidence |
| M16 - Milter adapter | Implemented: SMTP context collection, EOM daemon call, action application, timeout and fail-closed behavior, byte-fidelity metadata, portable fixtures, and real Postfix qualification | original estimate 5 to 12 hours; historical | High; completed with adapter and MTA integration evidence |
| M17 - Exim adapter | Completed and Linux-qualified: source-linked `local_scan()` inbound adapter, daemon-backed sign/revise `transport_filter`, exact action/fidelity/evidence contracts, protected runtime and packaging validation, and 5 × 43 passing authenticated upstream/Debian/Ubuntu matrix cases with passing privacy verification | 4 to 10 agent-days | High; completed with candidate-bound evidence import |
| M18 - Test vectors and conformance suite | Implemented: digest-bound draft-versioned positive/negative/replay vectors, generated-client OpenAPI fixtures, portable Milter fixtures, real Postfix Docker qualification, deterministic CI reports, and a separate Linux Exim qualification producer. Portable reports never claim Exim execution; full reports fail closed without verified imported evidence bound to the current candidate | 4 to 12 hours | High |
| M19 - Security hardening | Implemented: closed first-party fuzz inventory, composable resource limits, whole-product logging/privacy review, repeated race tests, govulncheck, datasource/replay abuse, recipe bombs, OpenAPI abuse fixtures, Milter hostile-peer and real Postfix regression evidence, plus the candidate-bound Exim qualification capability consumed through full conformance | 5 to 14 hours | High |
| M20 - Packaging, container delivery, documentation, and operator guide | Implemented: reproducible Go 1.26 product containers, non-root runtime, health checks, OCI metadata, multi-architecture build automation, SBOM/provenance/vulnerability gates, Compose deployment, API/architecture/security/config/datasource/replay/observability/operator guides, rollback, and parser-checked examples | original estimate 1 to 3 agent-days; historical | High; completed with supply-chain and operator-documentation gates |
| M21 - Interop and reference polish | Implemented through candidate preparation: external comparison, draft issue log, public API review, conformance and compatibility reports, candidate-bound evidence, and release gates. Tag and artifact publication remain separately authorized release operations | original estimate 1 to 3 days; historical | Very high; candidate work completed, publication not implied |
| M22 - LDAP and SQL datasource providers and legacy migration | Completed: RNS DKIM2 LDAP schema under `1.3.6.1.4.1.31612.1.7`, native v2 key custody, bounded LDAP and PostgreSQL/MySQL/MariaDB readers, immutable generation publication, provider parity, deployable schema/DDL, secret-safe OpenDKIM bootstrap, fresh DNS proof, forward-only rollback, and operator documentation | measured implementation and rollout evidence is retained in the completed implementation specifications | Very high; completed with production LDAP and disposable multi-database evidence |
| M23 - Native domain onboarding | Implemented candidate: offline domain intent, complete-generation cloning, native RSA/Ed25519 generation, protected receipt/journal recovery, export-only DNS records, fresh DNS/SPKI proof, and digest-bound stage/readback/activation parity for LDAP, PostgreSQL, MySQL, and MariaDB | Exact Prompt 01-11 spans and review/rework variance are retained in the ignored execution ledger; the original 6-to-14-hour estimate excluded production DNS and rollout | Very high; four-backend disposable evidence and Prompt 01-10 reviews complete, fresh final closeout review still required |
| M24 - External vector corpus | Removed: the retained Draft-02 fixture corpus, checker, and parser-refusal lane were deleted because checkout-time line-ending conversion meant the tested bytes were not the immutable Git blob bytes claimed by the manifest | measured in the historical ignored execution ledger | Closed without a conformance or interoperability claim; runnable implementation comparison remains under M21 |
| M25 - Outgoing delivery-status signing | Completed: byte-preserving RFC 6522 evidence, Draft Section 12.1 embedded verification, Section 12.1.2 local alignment, dedicated `delivery_status` profile use, route ticket, protected capability, `POST /v1/dsn/sign`, and the Postfix `{postfix_internal_origin}` adapter | measured in the ignored execution ledger | High; completed with independent review and live Postfix rollout evidence |
| M26 - Received delivery-status evaluation and DSN propagation | Implemented candidate: read-only Section 16.4 evaluation inside `/v1/process` with datasource-defined locality, Section 16.3 rebuild across `nd=` and imaginary-hop runs with recipe undo, previous-hop signature verification, and headers-only degradation, `POST /v1/dsn/propagate` and `POST /v1/dsn/propagate/commit` with removed-completion-signature authority and a two-phase replay gate, the MTA-neutral `cmd/dkim2-dsn-propagator` LMTP-to-SMTP adapter, `dkim2ctl` fixtures, inbound Milter tolerance, Rspamd projection, and Postfix qualification without patches | measured in the ignored execution ledger against a 4-to-6-engineering-day estimate | Very high; independent final closeout review of rebuild correctness and the new authority boundary remains separate |

Total rough implementation estimate:

- MVP core verification path without recipes, DNS, daemon, datasource providers,
  or Milter: 4 to 8 agent-hours including guardrails and vectors.
- Useful HTTP verification daemon with DNS, policy, OpenAPI, config, Fx
  composition, generated test client, and observability: 2 to 5 agent-days.
- Signing plus conservative revision support: 3 to 7 agent-days.
- Operational Milter with datasource/replay integration and strong tests: 5 to
  12 agent-days.
- Operational Exim adapter with datasource/replay integration, inbound
  `local_scan()`, outbound `transport_filter`, and distribution-baseline tests:
  4 to 10 agent-days.
- Operational LDAP/SQL providers and a protected legacy OpenDKIM migration:
  completed under M22; the original 2-to-6-agent-day estimate is historical.
- Reference-quality implementation with vectors, fuzzing, security hardening,
  datasource providers, replay storage, observability, documentation, and
  interop work: 14 to 36 agent-days.

### 15.1 Stabilization And Real-Operation Budget

The calibrated milestone estimates above measure implementation throughput:
specification, prompt-pack execution, code, focused tests, fuzz smoke, local
guardrails, and concise documentation. They do not pretend that the first
completed implementation is release-final.

Real operation needs a separate stabilization budget on top of implementation:

- Beta cycles for realistic message corpora, real DNS behavior, daemon runtime
  configuration, datasource/replay behavior, Milter integration, and operator
  workflows.
- RC cycles for bug fixing after packaging, deployment, upgrade, rollback,
  logging, metrics, and interop feedback.
- Draft-follow-up work when DKIM2 or DKIM2 DNS text changes after vectors or
  implementation behavior already exist.
- Regression work from external test vectors, other implementations, MTAs,
  malformed-but-observed mail, and operational edge cases.
- Release engineering, changelogs, compatibility notes, migration notes,
  support diagnostics, and security review sign-off.

Plan stabilization independently from implementation. A practical first budget
is:

| Release scope | Implementation estimate | Additional stabilization budget |
| --- | ---: | ---: |
| Library MVP, no daemon or Milter | 4 to 8 agent-hours | 1 to 3 beta/RC days |
| HTTP verification daemon | 2 to 5 agent-days | 3 to 7 beta/RC days |
| Signing and revision support | 3 to 7 agent-days | 4 to 10 beta/RC days |
| Operational Milter path | 5 to 12 agent-days | 1 to 3 beta/RC weeks |
| Operational Exim path | 4 to 10 agent-days | 1 to 3 beta/RC weeks |
| Operational LDAP/SQL and legacy migration path | 2 to 6 agent-days | 1 to 3 beta/RC weeks |
| Reference-quality public release | 14 to 36 agent-days | 2 to 6 beta/RC weeks |

The stabilization budget should shrink only after repeated production-like
runs show low defect rates. It may grow if draft semantics change, if external
test vectors disagree with local interpretation, or if Milter fidelity and
operational replay/datasource behavior expose real-world edge cases.

The highest uncertainty is not Go coding speed. M1 through M4 show that
library-internal implementation with focused specs, prompt packs, and guardrails
is usually hour-scale. The highest remaining uncertainty is draft
interpretation around recipes, DNS/key-record behavior, Milter message
fidelity, Exim hook fidelity, generated service contracts, runtime integration,
and the lack of mature external DKIM2 test vectors.

## 16. Milestone Dependency Graph

```text
M0
 |
M1 --> M2 --> M3 --> M4 --> M5 MVP
                         |
                         +--> M6 DNS --> M7 Policy
                         |                |
                         |                +--> M13 OpenAPI daemon --> M14 test client
                         |                                      |          |
                         |                                      +----------+--> M15 observability
                         |
                         +--> M8 recipe apply --> M9 recipe generation --> M10 signing/revising
                                                    |                      |
                                                    +----------------------+
                                                                           |
M11 datasource --> M12 replay store --------------------------------------+
       |
       +-------------------------> M22 LDAP/SQL providers and migration
                                      ^                         |
M13 daemon config/lifecycle ---------+                         +--> M23 native domain onboarding
                                                                           |
M13/M14/M15/M10/M12 --------------------------------------------------> M16 Milter
                         |
                         +--------------------------------------------> M17 Exim

M18 vectors should grow continuously from M1 onward.
M19 security hardening should run continuously after M2 and becomes mandatory
before public reference releases.
M20 packaging and documentation should run continuously after M0, with final
runtime images gated on the daemon and adapter binaries they contain.
M21 library, daemon, and Milter interop starts once M13, M14, M16, and the M18
vector suite are useful. Exim compatibility is Linux-qualified through the
completed M17 five-row matrix and remains limited to its exact candidate-bound
evidence.
M22 starts after the M11 contracts and M13 daemon configuration/lifecycle are
stable. It remains after the first public preview and does not block the
flat-file-backed preview, M16, or M17.
M23 is implemented after M22 native custody and publication and reuses the
M13 command/config, M15 privacy, M19 hardening, and M20 operator-delivery
contracts. Its operation file is a closed protected union: before the first
public `planned` state it may contain only an internal planning receipt, which
is synced before the revisioned backend claim and atomically promoted to the
full operation journal. It does not add a REST administration path or change
`dkim2ctl`.
M17 Exim starts after the daemon action contract, signing/revision behavior,
datasource/replay policy, observability, and release compatibility matrix are
stable enough to test against real Exim baselines.
```

## 17. Draft Baseline Risks

The current draft has unfinished or unstable areas:

- Architecture references are still marked `TBA`.
- EAI considerations are marked `TBA`.
- IANA considerations are marked `TBA`.
- Security considerations are marked `TBA`.
- Recipe details may still change.
- The DNS key draft and header draft may not evolve in lockstep.
- Implementers may discover ambiguous Milter and SMTP edge cases.
- Exim integration has separate hook and message-fidelity semantics from
  Milter integration.

The implementation should track these as explicit issues rather than burying
interpretation choices in code.

## 18. Planning Questions

### 18.1 Resolved Decisions

1. Public module namespace:
   The library module path is `github.com/croessner/dkim2`, with command modules
   below `github.com/croessner/dkim2/cmd/`. That identity remains canonical so
   publication does not create competing import paths or require a repository
   relocation. `github.com/go-dkim2/dkim2` is a public read-only source mirror;
   it must retain the canonical `go.mod` declarations and must not publish an
   independent tag or release history.
2. Daemon message input model:
   `dkim2d` accepts raw RFC 5322 message input for DKIM2 processing. The stable
   API does not include a structured Milter-specific input model, and no later
   Milter-only API change is planned by default. Milter adapters must submit raw
   RFC 5322 input to the daemon; any callback reconstruction or fidelity
   limitation is handled in the adapter layer and its diagnostics.
3. Milter failure policy:
   The reference Milter defaults to fail-closed or tempfail for daemon
   unavailability, invalid daemon responses, unacceptable raw-message fidelity,
   and ambiguous DKIM2 processing state. A fail-open mode may exist for pilot or
   deployment compatibility, but only as an explicit configuration that is
   visible in effective config, logs, metrics, and operator documentation.
4. Recipe conformance and minimization:
   The reference implementation must fully support draft-conformant recipe
   parsing, validation, application, generation, the `b:null` body-unavailable
   state, previous-message reconstruction, and hash verification. Generated
   recipes must be
   correct, deterministic, bounded, and reproducible, but they are not required
   to be minimal. Recipe minimization is deferred as an optimization milestone
   and must not affect verification correctness.
5. DNSSEC handling:
   DNSSEC is not modeled as part of DKIM2 protocol conformance because the
   current DKIM2 specification and DKIM2 DNS draft define no DNSSEC
   MUST/SHOULD/MAY behavior. DNSSEC validation state may be exposed only as
   optional, non-normative resolver diagnostics when a resolver can provide it.
   It must not affect default DKIM2 verification results, output states,
   `Authentication-Results` style output, or policy. This decision must be
   revisited if later drafts add DNSSEC guidance, especially when the currently
   open Security Considerations section is completed.
6. EAI handling under Draft-09 Section 18:
   envelope and From domains are mapped from U-labels to lowercase A-labels
   with a strict IDNA2008 registration profile (no compatibility mapping, NFC
   required, Bidi and joiner rules). Signers record A-labels in `mf=` and
   `rt=`; recorded U-labels fail closed. RFC 6531 UTF-8 local parts are
   recorded and compared unchanged. Message bytes are never rewritten. The
   profile from `golang.org/x/net/idna` collapses the IDNA2008 NV8 and XV8
   categories, a documented validator limitation (`DKIM2-ISSUE-0003`).
7. `Authentication-Results` output:
   `dkim2d` may optionally produce action-plan entries for adding
   `Authentication-Results` header fields. This output is configured local
   trust-boundary reporting and is not part of DKIM2 protocol verification
   state. It must be generated by a strict formatter and must not include raw
   errors, secrets, protected values, raw recipient lists, or unbounded text.
8. Implemented datasource providers:
   M11 provides an immutable in-memory general datasource for tests, examples,
   and static deployments plus the confined flat-file daemon backend. M22 adds
   daemon-owned LDAP, PostgreSQL, MySQL, and MariaDB providers behind the same
   exact storage-neutral contracts. Network providers load one native
   `dkim2-datasource-v2` public/private generation and build an in-memory signer;
   flat-file alone uses a local protected private manifest. Their mapping,
   consistency, paging, cancellation, redaction, RNS LDAP OID allocation, and
   legacy OpenDKIM bootstrap contracts are implemented without introducing a
   driver into the standalone library.
   Replay storage is tracked separately: the Redis-compatible provider (Redis
   or Valkey) is the production replay store backend, behind a
   storage-neutral replay interface. All datasource and
   replay interfaces must be designed so providers can be added without
   changing protocol packages or public domain contracts.
9. Storage-backed replay detection:
   Storage-backed replay detection is part of the first daemon release as an
   explicit policy-capable feature. It must use an open-source storage backend,
   privacy-preserving replay keys, configurable retention windows, bounded error
   handling, and clear policy semantics. It is implemented in daemon/service
   layers rather than as hidden protocol-core behavior.
10. Default replay store backend:
    A Redis-compatible server (Redis 7.0+ or Valkey 7.2+) is the default
    production replay-store backend (`replay.backend: redis`), reached through
    go-redis v9 in standalone, Sentinel, or cluster topology. It replaced the
    first standalone-only Valkey provider, whose audited single-authority
    model forbade retries and topology changes. Retry and redirect safety now
    comes from nonce-bearing self-identifying writes rather than from
    forbidding retries; unprovable outcomes stay `indeterminate`, and no
    global exactly-once claim is made. The architecture still requires a storage-neutral replay-store
    interface so later PostgreSQL, Cassandra-compatible, LDAP-adjacent, or
    other open-source providers can be added without changing protocol
    packages, public result semantics, OpenAPI contracts, or Milter adapter
    behavior.
11. OpenAPI generator:
    The first generated server/client artifacts use `oapi-codegen` pinned to
    `github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.8.0`.
    Generated artifacts are committed, reviewed, and checked by guardrails for
    stale output. Generator upgrades are explicit dependency changes, not
    implicit `latest` drift.
12. `dkim2ctl` initial role:
    `dkim2ctl` starts as an OpenAPI-backed test and conformance client with
    fixture execution, daemon smoke checks, negative API request tests, stable
    JSON output, and rich transport diagnostics. Privileged datasource and key
    administration remains outside its generated REST client boundary. Native
    domain onboarding belongs to the offline `dkim2d datasource domain`
    control plane rather than a normal authenticated mutation API.
13. DKIM2 telemetry attributes:
    DKIM2 telemetry uses a tiered allowlist. Default logs, traces, and metrics
    carry only low-cardinality operational facts. Richer diagnostics require
    explicit debug modules and may use only bounded, redacted, bucketed, or
    deployment-local keyed-hash values. Prometheus labels remain strictly
    low-cardinality and must not include raw or hashed identity values.
14. Exim adapter compatibility:
    Exim integration is a separate adapter family from Milter integration. The
    compatibility matrix is refreshed for each DKIM2 release and covers the
    current upstream Exim release plus the Exim package versions from the most
    widely deployed server distributions that published a new LTS, stable, or
    enterprise long-term release in the previous 12 months, provided Exim is in
    the distribution's official supported package repositories. Unsupported
    third-party repositories and vendor-unmaintained packages do not define
    support targets.
15. RNS LDAP schema and legacy OpenDKIM migration:
    DKIM2 owns the dedicated RNS LDAP subtree
    `1.3.6.1.4.1.31612.1.7`, with `.1` for attributes and `.2` for object
    classes. The historical `DKIM` and `rnsMSDKIM` schemas are never runtime
    compatibility aliases. M22 may bootstrap a new immutable generation from
    validated active OpenDKIM RSA/Ed25519 pairs through a separate secret-safe
    migration command. Private keys move only into native v2 key-material
    records behind new opaque handles; DKIM AUIDs and LDAP timestamps do not become DKIM2
    fields. Legacy lookup-domain/signing-domain disagreement is rejected for
    automatic migration because the datasource contract has exact domain
    identity and no alias or fallback semantics.
16. Native domain onboarding:
    M23 adds an offline privileged workflow that clones one complete native
    generation, adds one exact domain with freshly generated RSA and/or
    Ed25519 credentials, exports DNS-03 records, proves the configured fresh
    recursive resolver path against staged SPKI, and activates only through
    exact current, state, readback, and
    candidate-content-digest fences. Publication state is fenced separately
    from the digest; candidates are committed and noncurrent before DNS, and
    activation changes only monotonic old-current evidence plus current. Empty
    LDAP bootstrap uses atomic Add rather than a placeholder. Active generations are never delta-mutated,
    private keys never enter the operation journal, DNS mutation remains
    external, and LDAP/PostgreSQL/MySQL/MariaDB expose the same administrative
    semantics. Operation identity allocation is separated from claimed
    collision allocation: the tool first persists an owner-only internal
    planning receipt containing the random operation identity, authority, and
    expected administration revision, and only then may claim the backend.
    The receipt and full journal are a closed tagged union at one protected
    operation path; atomic promotion to `planned` preserves the public state
    machine beginning at `planned`. Exact lock observation and same-operation
    release can recover every pre-plan crash. Closed internal receipt phases
    distinguish claim-pending, allocation-resumable, release-required,
    unresolved, and closed evidence; only release-required reconciliation may
    retry an ambiguous Release. Explicit reconciliation may directly close
    unresolved evidence after authoritative ownerless exact-revision proof,
    without Release or an artificial release-required transition. Conversely,
    release-required plus ownerless unchanged revision remains open until exact
    owned cleanup or ownerless next-revision proof. After an ambiguous receipt
    save, the fresh union reload is authoritative for result and telemetry even
    when its receipt phase differs from the attempted in-memory transition; the
    differing phase forbids further backend mutation. Failed, absent, malformed,
    or journal-only receipt readback reports no receipt presence or phase and
    remains reconciliation-gated. Closed receipts are retained as idempotent
    tombstones and may be replaced by a new operation only through exact
    ownerless-revision CAS.
    Ambiguous receipt-to-journal promotion accepts a fresh planned journal only
    when plan digest, typed operation, administration revision, authority, and
    pristine planned state exactly match the attempted journal; document
    revision is the sole permitted CAS difference. A fresh receipt must match
    the attempted receipt recovery phase exactly. The weaker intent/DNS request
    comparison is reserved for a new idempotent operator retry and cannot
    recover an ambiguous promotion.

### 18.2 Remaining Open Questions

No remaining open architecture start questions are tracked in this version.
Later draft changes, implementation findings, interoperability tests, or
security review may open new questions without changing the document version
while this remains an initial `0.1.0-draft`.

## 19. First Implementation Recommendation

The first implementation target should be the MVP core verification path. That
means a library-only vertical slice that proves the DKIM2 protocol core before
adding daemon, datasource, observability, Milter, or recipe complexity.

Implementation order:

1. Build `internal/rawmsg`.
2. Build `internal/instance` and `internal/signature` parsers.
3. Build `internal/canonical` with golden tests.
4. Build static-key signature verification without DNS.
5. Build structured verification results and current-message checks.
6. Add draft-versioned MVP golden vectors.
7. Add fuzz seeds and first resource-limit tests.
8. Run `make guardrails` as the MVP quality gate.

This order keeps the project anchored in deterministic local tests before
network behavior, datasource behavior, observability exporters, recipe
generation, or Milter behavior complicates the feedback loop.
