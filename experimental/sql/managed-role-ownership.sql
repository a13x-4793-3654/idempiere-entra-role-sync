-- Experimental only. Do not apply to a production database.
BEGIN;

CREATE TABLE adempiere.x_entra_managed_role_ownership (
    ad_user_id numeric(10, 0) NOT NULL
        REFERENCES adempiere.x_entra_identity_binding(ad_user_id),
    ad_role_id numeric(10, 0) NOT NULL REFERENCES adempiere.ad_role(ad_role_id),
    group_id uuid NOT NULL CHECK (group_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    ad_user_roles_uu uuid NOT NULL UNIQUE,
    PRIMARY KEY (ad_user_id, ad_role_id)
);

CREATE FUNCTION adempiere.x_entra_role_ownership_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'managed role ownership cannot be changed or deleted'
        USING ERRCODE = 'check_violation';
END;
$$;

CREATE TRIGGER x_entra_role_ownership_immutable
BEFORE UPDATE OR DELETE ON adempiere.x_entra_managed_role_ownership
FOR EACH ROW EXECUTE FUNCTION adempiere.x_entra_role_ownership_immutable();

COMMIT;
