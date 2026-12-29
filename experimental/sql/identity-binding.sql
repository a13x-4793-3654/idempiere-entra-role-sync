-- Experimental only. Do not apply to a production database.
BEGIN;

CREATE TABLE adempiere.x_entra_identity_binding (
    tenant_id uuid NOT NULL CHECK (tenant_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    object_id uuid NOT NULL CHECK (object_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    ad_user_id numeric(10, 0) NOT NULL REFERENCES adempiere.ad_user(ad_user_id),
    managed_client_id numeric(10, 0) NOT NULL REFERENCES adempiere.ad_client(ad_client_id),
    is_active boolean NOT NULL DEFAULT true,
    CONSTRAINT x_entra_binding_pk PRIMARY KEY (tenant_id, object_id),
    CONSTRAINT x_entra_binding_user_unique UNIQUE (ad_user_id),
    CONSTRAINT x_entra_binding_user_positive CHECK (ad_user_id > 0),
    CONSTRAINT x_entra_binding_client_positive CHECK (managed_client_id > 0)
);

CREATE FUNCTION adempiere.x_entra_binding_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' OR
        (NEW.tenant_id, NEW.object_id, NEW.ad_user_id, NEW.managed_client_id)
        IS DISTINCT FROM
        (OLD.tenant_id, OLD.object_id, OLD.ad_user_id, OLD.managed_client_id) THEN
        RAISE EXCEPTION 'identity bindings cannot be deleted or reassigned'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER x_entra_binding_immutable
BEFORE UPDATE OR DELETE ON adempiere.x_entra_identity_binding
FOR EACH ROW EXECUTE FUNCTION adempiere.x_entra_binding_immutable();

COMMIT;
