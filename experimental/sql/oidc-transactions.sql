-- Experimental only. Do not apply to a production database.
BEGIN;

CREATE TABLE adempiere.x_entra_oidc_transaction (
    session_hash bytea PRIMARY KEY CHECK (octet_length(session_hash) = 32),
    state_hash bytea NOT NULL UNIQUE CHECK (octet_length(state_hash) = 32),
    nonce varchar(64) NOT NULL,
    code_verifier varchar(64) NOT NULL,
    tenant_id uuid NOT NULL CHECK (tenant_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    client_id uuid NOT NULL CHECK (client_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    redirect_uri text NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX x_entra_oidc_expiry_idx ON adempiere.x_entra_oidc_transaction (expires_at);

COMMIT;
