-- Quest backend schema. Privacy rule: no plaintext message column exists anywhere.

CREATE TABLE IF NOT EXISTS users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  username text NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9_]{3,32}$'),
  password_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS devices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  fingerprint text NOT NULL,
  identity_key text NOT NULL,   -- public curve25519 key
  signing_key text NOT NULL,    -- public ed25519 key
  fcm_token text,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen timestamptz NOT NULL DEFAULT now(),
  UNIQUE (user_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS one_time_keys (
  id bigserial PRIMARY KEY,
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  key_id text NOT NULL,
  public_key text NOT NULL,
  UNIQUE (device_id, key_id)
);

CREATE TABLE IF NOT EXISTS sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  token_hash text NOT NULL UNIQUE,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS login_attempts (
  id bigserial PRIMARY KEY,
  username text NOT NULL,
  user_id uuid,
  success boolean NOT NULL,
  ip_prefix text NOT NULL,
  fingerprint text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_login_username_time ON login_attempts (username, created_at);
CREATE INDEX IF NOT EXISTS idx_login_user_time ON login_attempts (user_id, created_at);

CREATE TABLE IF NOT EXISTS conversations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  type text NOT NULL CHECK (type IN ('direct','group')),
  name text,
  created_by uuid NOT NULL REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS conversation_members (
  conversation_id uuid NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  joined_at timestamptz NOT NULL DEFAULT now(),
  removed_at timestamptz,
  PRIMARY KEY (conversation_id, user_id)
);

-- One row per recipient device. 'ciphertext' is opaque to the server.
CREATE TABLE IF NOT EXISTS messages (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  conversation_id uuid NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  sender_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  sender_device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  recipient_device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('olm','megolm','keyshare')),
  msg_type int,
  ciphertext text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_messages_recipient ON messages (recipient_device_id, created_at);

CREATE TABLE IF NOT EXISTS files (
  id uuid PRIMARY KEY,
  conversation_id uuid NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  uploader_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  size_bytes bigint NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS transfers (
  id bigserial PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  conversation_id uuid,
  size_bytes bigint NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_transfers_user_time ON transfers (user_id, created_at);

CREATE TABLE IF NOT EXISTS security_events (
  event_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  event_type text NOT NULL CHECK (event_type IN
    ('LINK_FLAG','TEXT_FLAG','LOGIN_ANOMALY','TRANSFER_ANOMALY','OPEN_ANYWAY_OVERRIDE')),
  ts timestamptz NOT NULL DEFAULT now(),
  affected_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  related_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  conversation_id uuid,
  ref_event_id uuid REFERENCES security_events(event_id) ON DELETE SET NULL,
  detector_version text NOT NULL,
  internal_risk_score real NOT NULL DEFAULT 0,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  -- schema-level guarantee: TEXT_FLAG carries ONLY a fixed category + scores, never free text
  CONSTRAINT text_flag_enum_only CHECK (
    event_type <> 'TEXT_FLAG' OR (
      payload ? 'category'
      AND payload->>'category' IN ('OTP_SCAM','LOTTERY_SCAM','BANK_ALERT_SCAM','URGENCY_THREAT','OTHER_TEXT_SCAM')
      AND (NOT (payload ? 'attackType') OR payload->>'attackType' IN ('EMAIL_PHISHING','SPEAR_PHISHING','WHALING','CLONE_PHISHING','SMISHING','VISHING','WEBSITE_PHISHING'))
      AND (payload - 'category' - 'mlScore' - 'heuristicScore' - 'attackType') = '{}'::jsonb
    )
  )
);
-- Upgrade existing databases while retaining the text privacy allowlist.
ALTER TABLE security_events DROP CONSTRAINT IF EXISTS text_flag_enum_only;
ALTER TABLE security_events ADD CONSTRAINT text_flag_enum_only CHECK (
  event_type <> 'TEXT_FLAG' OR (
    payload ? 'category'
    AND payload->>'category' IN ('OTP_SCAM','LOTTERY_SCAM','BANK_ALERT_SCAM','URGENCY_THREAT','OTHER_TEXT_SCAM')
    AND (NOT (payload ? 'attackType') OR payload->>'attackType' IN ('EMAIL_PHISHING','SPEAR_PHISHING','WHALING','CLONE_PHISHING','SMISHING','VISHING','WEBSITE_PHISHING'))
    AND (payload - 'category' - 'mlScore' - 'heuristicScore' - 'attackType') = '{}'::jsonb
  )
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON security_events (ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_user ON security_events (affected_user_id, event_type, ts);
CREATE INDEX IF NOT EXISTS idx_events_ref ON security_events (ref_event_id);

-- Admin side: fully separate from user tables
CREATE TABLE IF NOT EXISTS admin_users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  username text NOT NULL UNIQUE,
  password_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS admin_audit_log (
  id bigserial PRIMARY KEY,
  admin_id uuid REFERENCES admin_users(id) ON DELETE SET NULL,
  action text NOT NULL,
  detail jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS allowlist_entries (
  id bigserial PRIMARY KEY,
  domain text NOT NULL UNIQUE,
  note text,
  added_by uuid REFERENCES admin_users(id) ON DELETE SET NULL,
  added_at timestamptz NOT NULL DEFAULT now()
);
