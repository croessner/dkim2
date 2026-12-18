-- Admit P-384 for DKIM2 credentials and custody. Stop all writers before applying.
ALTER TABLE dkim2_credentials
  DROP CONSTRAINT dkim2_credential_algorithm;
ALTER TABLE dkim2_credentials
  ADD CONSTRAINT dkim2_credential_algorithm
    CHECK (algorithm IN ('rsa-sha256', 'ed25519-sha256', 'nistp384-sha384', 'mldsa44'));

ALTER TABLE dkim2_key_material
  DROP CONSTRAINT dkim2_key_algorithm;
ALTER TABLE dkim2_key_material
  ADD CONSTRAINT dkim2_key_algorithm
    CHECK (algorithm IN ('rsa-sha256', 'ed25519-sha256', 'nistp384-sha384', 'mldsa44'));
