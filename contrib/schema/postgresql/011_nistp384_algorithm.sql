-- Admit P-384 for DKIM2 credentials and custody. Stop all writers before applying.
BEGIN;

LOCK TABLE dkim2_datasource.credentials,
  dkim2_datasource.key_material IN ACCESS EXCLUSIVE MODE;

ALTER TABLE dkim2_datasource.credentials
  DROP CONSTRAINT credentials_algorithm_check;
ALTER TABLE dkim2_datasource.credentials
  ADD CONSTRAINT credentials_algorithm_check
  CHECK (algorithm IN ('rsa-sha256', 'ed25519-sha256', 'nistp384-sha384', 'mldsa44'));

ALTER TABLE dkim2_datasource.key_material
  DROP CONSTRAINT key_material_algorithm_check;
ALTER TABLE dkim2_datasource.key_material
  ADD CONSTRAINT key_material_algorithm_check
  CHECK (algorithm IN ('rsa-sha256', 'ed25519-sha256', 'nistp384-sha384', 'mldsa44'));

COMMIT;
