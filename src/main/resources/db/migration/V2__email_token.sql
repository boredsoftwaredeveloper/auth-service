-- One-time tokens sent by email. Only the SHA-256 of a token is stored, so a database read cannot be replayed.
CREATE TABLE email_token (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES user_account (id) ON DELETE CASCADE,
    purpose varchar(24) NOT NULL CHECK (purpose IN ('VERIFY_EMAIL', 'RESET_PASSWORD')),
    token_hash varchar(64) NOT NULL UNIQUE,
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX ix_email_token_user_purpose ON email_token (user_id, purpose);
