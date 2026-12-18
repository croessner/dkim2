# DKIM2 message draft 11 and DNS draft 04

Target [spec-11](https://www.ietf.org/archive/id/draft-ietf-dkim-dkim2-spec-11.txt)
includes the changes in [spec-10](https://www.ietf.org/archive/id/draft-ietf-dkim-dkim2-spec-10.txt).
Use [dns-04](https://www.ietf.org/archive/id/draft-ietf-dkim-dkim2-dns-04.txt)
for public keys. Do not deploy mixed result vocabularies.

* Sections 13 and 14 reserve PASS for full verification. Never emit the
  intermediate draft's FULLPASS. A locally permitted Null Recipe can yield
  LOCALPASS only after all checkable history, custody, author and signature
  checks succeed. Default denial yields PERMERROR. Never infer earlier body
  hashes or promote LOCALPASS to full verification.
* Sections 11.2 and 14 require an authentic changed From in the same revision
  as a non-null body change after m=1. An unchanged From yields PERMERROR.
* Keep SHA-256 and SHA-512 instance hashes separate from signature hashes.
  Support RSA-SHA256, Ed25519-SHA256, nistp384-sha384 and pure mldsa44.
  Evaluate policy per set before comma conjunction and pipe alternatives.
  Retain RSA verification starting at 1024 bits. Local signing requires
  at least 3072 bits. Inventory smaller credentials before upgrading.
* Prefer P-384 for new signing only after interoperability checks. Stage
  ML-DSA-44 alongside it with a distinct selector. Preserve existing DKIM1
  records. DNS k=nistp384 uses a 97-byte uncompressed point. The signature
  covers the SHA-384 digest and consists of two 48-byte big-endian integers.

## Operator controls and coordinated upgrade

All five command modules and the library must agree on the message draft.
Rebuild the daemon, CLI, Milter, Exim and DSN propagator together. Regenerate
OpenAPI clients. Replace verifier projection bindings together with the
Rspamd consumer. Replay admission requires a verified draft-11 projection.
The draft-09 declaration tuple, SHA-256 preference, byte framing and both
HMAC domain labels remain unchanged. Preserve the authoritative database,
prefix, HMAC, epoch, counting policy and retention. Never clear records.
Drain old writers and in-flight reservations before switching all readers.

### Upgrading from draft 06

The canonical-byte key cannot be recovered from a declaration digest.
Verify the exact deployed version against the retained draft-06 vectors.
For Redis or Valkey, set `replay.draft06_bridge: true` and
`replay.count_direct_deliveries: true` together before resuming SMTP.
The environment switch is `DKIM2D_REPLAY_DRAFT06_BRIDGE`. Keep Null Recipes
disabled. Keep the same protected material and datastore as above. Allow
capacity for two records and two sequential operations per new delivery.
The verifier reconstructs the authenticated origin and reproduces the old
Auto-Submitted and VBR-Info exclusions only for this check. A missing
coordinate fails closed. Atomic NX on the old key gates insertion of the
current key. A hit stops processing as a duplicate subject to authenticated
fanout policy. Neither hit extends the TTL. An uncertain write can cause a
conservative duplicate on retry. Do not retry by clearing the old key.

After the maximum prior retention since the final old writer stopped,
disable the bridge on all replicas. Keep direct counting if required by
local policy. Do not roll back to an old-only writer after bridge removal.
This bridge covers first-seen checks only. Drain or isolate draft-06 DSN
propagation for its full outstanding retention before enabling propagation.
Memory-only state, a changed secret, epoch or prefix, or an incompatible
legacy frame requires a separate drain for the remaining lifetime.
No downgrade or reuse of old verification results is allowed.

Before enabling new credentials, stop writers and apply
`011_nistp384_algorithm.sql` after 010 on PostgreSQL or MySQL/MariaDB.
Keep the prior generation and DNS selectors available during overlap.
Verify publication against the staged SPKI before activation. Downgrade
only after removing P-384 from all generations the old software can load.
No schema change is required for DKIM1.

The following defaults preserve full verification and automatic transport.

```yaml
dns:
  tcp_only: false
verification:
  allow_null_recipes: false
  allowed_algorithms: "rsa-sha256,ed25519-sha256,nistp384-sha384,mldsa44"
```

The corresponding environment variables are `DKIM2D_DNS_TCP_ONLY`,
`DKIM2D_VERIFICATION_ALLOW_NULL_RECIPES` and
`DKIM2D_VERIFICATION_ALLOWED_ALGORITHMS`. The algorithm list uses exact
comma-separated names. Empty, duplicate and unknown entries are invalid.
A disabled algorithm contributes PERMERROR within its own signature group.
This setting only narrows inbound verification. Signing profiles still select
their credentials independently. Use `WithVerificationAlgorithms` and
`WithNullRecipes` for equivalent library controls.

The daemon sends ML-DSA-44 key lookups directly over TCP. Other queries use
EDNS with a 1232-byte UDP payload and retry truncated answers over TCP.
TCP-only mode also covers policy records and CNAME continuations. Reuse is
limited to one idle stream per configured resolver for ten seconds.
DNS concurrency, coalescing and lookup deadlines remain bounded. Exhausted
temporary resolver failures yield TEMPERROR.
