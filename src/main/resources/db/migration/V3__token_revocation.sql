-- Refresh-token reuse detection and access-token revocation.

-- SHA-256 of every refresh token that was rotated out. If one of them is presented again after the grace window,
-- the token was stolen or replayed, and the whole authorization (session) is revoked.
CREATE TABLE consumed_refresh_token (
    token_hash varchar(64) PRIMARY KEY,
    authorization_id varchar(100) NOT NULL,
    consumed_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX ix_consumed_refresh_token_consumed_at ON consumed_refresh_token (consumed_at);

-- Sessions (the `sid` claim of access tokens) whose tokens must be refused even though they have not expired yet.
-- Rows are only needed while the longest-lived access token of the session could still be valid.
CREATE TABLE revoked_session (
    sid varchar(100) PRIMARY KEY,
    revoked_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);

CREATE INDEX ix_revoked_session_expires_at ON revoked_session (expires_at);
