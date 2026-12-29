package org.idempiere.entrasync;

import java.sql.DriverManager;
import java.util.UUID;

/** Runs against disposable tables extracted from the target seed. */
public final class BoundRoleSeedSchemaTest {
    public static void main(String[] args) throws Exception {
        var identity = new AdministrativeAccessGate.Identity(
                UUID.fromString("00000000-0000-0000-0000-000000000001"),
                UUID.fromString("00000000-0000-0000-0000-000000000002"), 10);
        try (var connection = DriverManager.getConnection(
                required("LAB_JDBC_URL"), required("LAB_DB_USER"), required("LAB_DB_PASSWORD"))) {
            connection.setAutoCommit(false);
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
                        VALUES (10, 40, 0, 0, 0, 'test', 'fixture-only', 'N')
                        """);
                sql.executeUpdate("""
                        INSERT INTO adempiere.ad_role
                          (ad_role_id, ad_client_id, ad_org_id, createdby, updatedby, name,
                           isactive, ismasterrole, isaccessallorgs)
                        VALUES (20, 0, 0, 0, 0, 'system role', 'Y', 'N', 'Y')
                        """);
                sql.executeUpdate("""
                        INSERT INTO adempiere.ad_user_roles
                          (ad_user_id, ad_role_id, ad_client_id, ad_org_id, createdby, updatedby)
                        VALUES (10, 20, 0, 0, 0, 0)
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
                sql.executeUpdate("UPDATE adempiere.ad_user_roles SET isactive='N'");
                if (roles.isAssigned(connection, identity, 40, 20, 0)) {
                    throw new AssertionError("Inactive assignment must not grant a role");
                }
            } finally {
                connection.rollback();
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
