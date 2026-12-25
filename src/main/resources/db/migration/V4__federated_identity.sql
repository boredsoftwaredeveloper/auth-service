-- Sign-in with an external provider (Google, GitHub). An identity is the provider's own stable subject id, never the
-- email, which can change at the provider. One account can have several identities; an identity belongs to one account.
CREATE TABLE federated_identity (
    provider varchar(16) NOT NULL CHECK (provider IN ('google', 'github')),
    subject varchar(255) NOT NULL,
    user_id uuid NOT NULL REFERENCES user_account (id) ON DELETE CASCADE,
    email varchar(320) NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (provider, subject)
);

CREATE INDEX ix_federated_identity_user_id ON federated_identity (user_id);
