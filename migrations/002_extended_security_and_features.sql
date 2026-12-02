-- 002_extended_security_and_features.sql
-- Adds first-login password change, TOTP MFA, ECDSA device keys, device replacement workflow,
-- question revision history, and ECDSA offline authorization / package signing keys.

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS mfa_secret_enc TEXT;

ALTER TABLE devices
  ADD COLUMN IF NOT EXISTS public_key_spki TEXT;

CREATE TABLE IF NOT EXISTS device_replacement_requests (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  new_device_id TEXT NOT NULL,
  new_public_key_spki TEXT,
  device_label TEXT NOT NULL,
  device_model TEXT,
  os_version TEXT,
  reason TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
  reviewed_by TEXT,
  reviewed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_dev_replace_status ON device_replacement_requests(status, created_at DESC);

CREATE TABLE IF NOT EXISTS question_revisions (
  id TEXT PRIMARY KEY,
  question_id TEXT NOT NULL REFERENCES questions(id) ON DELETE CASCADE,
  revision INTEGER NOT NULL,
  snapshot_json JSONB NOT NULL,
  changed_by TEXT,
  change_summary TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_q_revisions ON question_revisions(question_id, revision DESC);

ALTER TABLE app_settings
  ADD COLUMN IF NOT EXISTS offline_auth_ttl_days INTEGER NOT NULL DEFAULT 7,
  ADD COLUMN IF NOT EXISTS study_set_size INTEGER NOT NULL DEFAULT 100,
  ADD COLUMN IF NOT EXISTS require_mfa_for_admins BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS signing_private_key_pem TEXT,
  ADD COLUMN IF NOT EXISTS signing_public_key_spki TEXT;
