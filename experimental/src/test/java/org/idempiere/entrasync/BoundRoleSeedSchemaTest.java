package org.idempiere.entrasync;

import java.sql.DriverManager;
import java.util.List;
import java.util.UUID;

/** Writes committed fixture data; run only against disposable target-seed tables. */
public final class BoundRoleSeedSchemaTest {
    public static void main(String[] args) throws Exception {
        var identity = new AdministrativeAccessGate.Identity(
                UUID.fromString("00000000-0000-0000-0000-000000000001"),
                UUID.fromString("00000000-0000-0000-0000-000000000002"), 10);
        try (var connection = DriverManager.getConnection(
                required("LAB_JDBC_URL"), required("LAB_DB_USER"), required("LAB_DB_PASSWORD"))) {
            var roles = new BoundRoleRepository();
            if (roles.isAssigned(connection, identity, 40, 20, 0)) {
                throw new AssertionError("Empty target-schema tables must not grant a role");
            }
            try (var sql = connection.createStatement()) {
                sql.executeUpdate("""
                        INSERT INTO adempiere.ad_client
                          (ad_client_id, ad_org_id, createdby, updatedby, value, name, authenticationtype)
                        VALUES (0, 0, 0, 0, 'system', 'system', 'SSO'),
                               (40, 0, 0, 0, 'client', 'client', 'SSO')
                        """);
                sql.executeUpdate("""
                        INSERT INTO adempiere.ad_user
                          (ad_user_id, ad_client_id, ad_org_id, createdby, updatedby, name, password, islocked)
                        VALUES (10, 40, 0, 0, 0, 'test', 'fixture-only', 'N'),
                               (11, 40, 0, 0, 0, 'test', 'fixture-only', 'N')
                        """);
                sql.executeUpdate("""
                        INSERT INTO adempiere.ad_role
                          (ad_role_id, ad_client_id, ad_org_id, createdby, updatedby, name,
                           isactive, ismasterrole, isaccessallorgs)
                        VALUES (20, 0, 0, 0, 0, 'system role', 'Y', 'N', 'Y'),
                               (30, 40, 0, 0, 0, 'client role', 'Y', 'N', 'Y')
                        """);
                sql.executeUpdate("""
                        INSERT INTO adempiere.ad_user_roles
                          (ad_user_id, ad_role_id, ad_client_id, ad_org_id, createdby, updatedby)
                        VALUES (10, 20, 0, 0, 0, 0), (11, 30, 40, 0, 0, 0)
                        """);
                sql.executeUpdate("""
                        INSERT INTO adempiere.x_entra_identity_binding
                          (tenant_id, object_id, ad_user_id, managed_client_id)
                        VALUES ('00000000-0000-0000-0000-000000000001',
                                '00000000-0000-0000-0000-000000000002', 10, 40)
                        """);
                if (!roles.isAssigned(connection, identity, 40, 20, 0)) {
                    throw new AssertionError("Active bound assignment was not found");
                }
                var system = new BoundRoleRepository.Selection(20, "system role", 0, "system");
                var client = new BoundRoleRepository.Selection(30, "client role", 40, "client");
                if (!roles.findManagedRoles(connection, identity, 40, 20, 30).equals(List.of(system))) {
                    throw new AssertionError("Another user's role appeared in the bound selection");
                }
                sql.executeUpdate("""
                        INSERT INTO adempiere.ad_user_roles
                          (ad_user_id, ad_role_id, ad_client_id, ad_org_id, createdby, updatedby)
                        VALUES (10, 30, 40, 0, 0, 0)
                        """);
                if (!roles.findManagedRoles(connection, identity, 40, 20, 30).equals(List.of(system, client))) {
                    throw new AssertionError("Both bound role assignments should be selectable");
                }
                var otherUser = new AdministrativeAccessGate.Identity(identity.tenantId(), identity.objectId(), 11);
                if (!roles.findManagedRoles(connection, otherUser, 40, 20, 30).isEmpty()) {
                    throw new AssertionError("A different user cannot reuse the binding");
                }
                sql.executeUpdate("UPDATE adempiere.x_entra_identity_binding SET is_active=false");
                if (!roles.findManagedRoles(connection, identity, 40, 20, 30).isEmpty()) {
                    throw new AssertionError("Inactive binding must not produce selectable roles");
                }
                sql.executeUpdate("UPDATE adempiere.x_entra_identity_binding SET is_active=true");
                sql.execute("BEGIN");
                try {
                    try {
                        roles.findManagedRoles(connection, identity, 40, 20, 30);
                        throw new AssertionError("Explicit transaction must be rejected");
                    } catch (java.sql.SQLException expected) {
                        if (!"Authorization lookup requires an idle PostgreSQL connection".equals(expected.getMessage())) {
                            throw expected;
                        }
                    }
                } finally {
                    sql.execute("ROLLBACK");
                }
                sql.executeUpdate("UPDATE adempiere.ad_user_roles SET isactive='N' WHERE ad_user_id=10");
                if (roles.isAssigned(connection, identity, 40, 20, 0)) {
                    throw new AssertionError("Inactive assignment must not grant a role");
                }
                if (!roles.findManagedRoles(connection, identity, 40, 20, 30).isEmpty()) {
                    throw new AssertionError("Inactive assignments must not be selectable");
                }
            }
        }
        System.out.println("BoundRoleSeedSchemaTest: all tests passed");
    }

    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException(name + " is required for the isolated test");
        }
        return value;
    }
}
