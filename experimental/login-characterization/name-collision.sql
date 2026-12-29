-- Synthetic characterization of the target Login.getRoles predicates, not
-- an execution of iDempiere or an authentication implementation.
BEGIN;
CREATE TEMP TABLE clients (id integer PRIMARY KEY, active boolean NOT NULL);
CREATE TEMP TABLE users (
    id integer PRIMARY KEY, home_client integer NOT NULL, name text NOT NULL,
    ldap_user text, email text, active boolean NOT NULL, password text
);
CREATE TEMP TABLE roles (
    id integer PRIMARY KEY, name text NOT NULL, active boolean NOT NULL,
    master boolean NOT NULL, all_orgs boolean NOT NULL
);
CREATE TEMP TABLE user_roles (
    user_id integer NOT NULL, role_id integer NOT NULL,
    client_id integer NOT NULL, active boolean NOT NULL
);
INSERT INTO clients VALUES (40, true), (41, true);
INSERT INTO users VALUES
    (10, 40, 'shared', NULL, 'shared@example.invalid', true, 'fixture'),
    (11, 41, 'shared', NULL, 'shared@example.invalid', true, 'fixture');
INSERT INTO roles VALUES
    (20, 'bound role', true, false, true),
    (30, 'other role', true, false, true),
    (31, 'inactive assignment', true, false, true);
INSERT INTO user_roles VALUES
    (10, 20, 40, true), (11, 30, 40, true), (11, 31, 40, false);

DO $test$
DECLARE
    legacy_names integer[];
    legacy_emails integer[];
    pinned integer[];
BEGIN
    -- Different home clients avoid getClients' same-home-client duplicate check.
    -- Both rows satisfy the relevant name or email user predicates.
    IF (SELECT count(*) FROM users
         WHERE password IS NOT NULL AND COALESCE(ldap_user, name) = 'shared'
           AND active) <> 2
       OR (SELECT count(*) FROM users
            WHERE password IS NOT NULL AND email = 'shared@example.invalid'
              AND active) <> 2 THEN
        RAISE EXCEPTION 'fixture does not reproduce ambiguous user selection';
    END IF;
    IF (SELECT count(DISTINCT home_client) FROM users
         WHERE COALESCE(ldap_user, name) = 'shared') <> 2 THEN
        RAISE EXCEPTION 'fixture requires different home clients';
    END IF;

    -- This reproduces the relevant active, client, role and all-org predicates
    -- of Login.getRoles with no role-type filter, once for each login mode.
    SELECT array_agg(r.id ORDER BY r.id) INTO legacy_names
      FROM users u JOIN user_roles ur ON u.id = ur.user_id AND ur.active
      JOIN roles r ON r.id = ur.role_id AND r.active
     WHERE u.password IS NOT NULL AND ur.client_id = 40
       AND COALESCE(u.ldap_user, u.name) = 'shared'
       AND NOT r.master AND u.active AND r.all_orgs
       AND EXISTS (SELECT 1 FROM clients c WHERE c.id = u.home_client AND c.active);
    SELECT array_agg(r.id ORDER BY r.id) INTO legacy_emails
      FROM users u JOIN user_roles ur ON u.id = ur.user_id AND ur.active
      JOIN roles r ON r.id = ur.role_id AND r.active
     WHERE u.password IS NOT NULL AND ur.client_id = 40
       AND u.email = 'shared@example.invalid'
       AND NOT r.master AND u.active AND r.all_orgs
       AND EXISTS (SELECT 1 FROM clients c WHERE c.id = u.home_client AND c.active);
    SELECT array_agg(r.id ORDER BY r.id) INTO pinned
      FROM users u JOIN user_roles ur ON u.id = ur.user_id AND ur.active
      JOIN roles r ON r.id = ur.role_id AND r.active
     WHERE u.password IS NOT NULL AND ur.client_id = 40
       AND u.id = 10
       AND NOT r.master AND u.active AND r.all_orgs
       AND EXISTS (SELECT 1 FROM clients c WHERE c.id = u.home_client AND c.active);
    IF legacy_names IS DISTINCT FROM ARRAY[20, 30]
       OR legacy_emails IS DISTINCT FROM ARRAY[20, 30]
       OR pinned IS DISTINCT FROM ARRAY[20] THEN
        RAISE EXCEPTION 'unexpected role selection result';
    END IF;
    RAISE NOTICE 'PASS: name/email merge two users; bound user ID does not';
END
$test$;
ROLLBACK;
