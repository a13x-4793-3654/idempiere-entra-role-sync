package org.idempiere.entrasync;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Set;
import java.util.UUID;

public final class IdentityBindingRepositoryTest {
    private static final UUID TENANT = UUID.fromString("00000000-0000-0000-0000-000000000001");
    private static final UUID OBJECT = UUID.fromString("00000000-0000-0000-0000-000000000002");
    private static final UUID OTHER_TENANT = UUID.fromString("00000000-0000-0000-0000-000000000003");
    private static final UUID OTHER_OBJECT = UUID.fromString("00000000-0000-0000-0000-000000000004");

    public static void main(String[] args) throws Exception {
        String url = required("LAB_JDBC_URL");
        String user = required("LAB_DB_USER");
        String password = required("LAB_DB_PASSWORD");
        var repository = new IdentityBindingRepository();
        try (Connection connection = DriverManager.getConnection(url, user, password);
                Statement sql = connection.createStatement()) {
            sql.executeUpdate("""
                    INSERT INTO adempiere.ad_client
                      (ad_client_id, ad_org_id, createdby, updatedby, value, name)
                    VALUES (40, 0, 0, 0, 'test-a', 'test-a'),
                           (41, 0, 0, 0, 'test-b', 'test-b')
                    """);
            sql.executeUpdate("""
                    INSERT INTO adempiere.ad_user
                      (ad_user_id, ad_client_id, ad_org_id, createdby, updatedby, name)
                    VALUES (10, 40, 0, 0, 0, 'test-a'),
                           (11, 41, 0, 0, 0, 'test-b')
                    """);
            sql.executeUpdate("""
                    INSERT INTO adempiere.x_entra_identity_binding
                        (tenant_id, object_id, ad_user_id, managed_client_id)
                    VALUES ('00000000-0000-0000-0000-000000000001',
                            '00000000-0000-0000-0000-000000000002', 10, 40)
                    """);

            var binding = repository.findByVerifiedClaims(connection, TENANT, OBJECT).orElseThrow();
            equal(binding.identity(), new AdministrativeAccessGate.Identity(TENANT, OBJECT, 10));
            equal(binding.clientId(), 40);
            equal(repository.isCurrentBinding(connection, binding.identity(), 40), true);
            equal(repository.isCurrentBinding(connection, binding.identity(), 41), false);
            equal(repository.isCurrentBinding(connection,
                    new AdministrativeAccessGate.Identity(TENANT, OBJECT, 11), 40), false);
            var group = UUID.fromString("00000000-0000-0000-0000-000000000005");
            var clientGroup = UUID.fromString("00000000-0000-0000-0000-000000000006");
            var gate = new AdministrativeAccessGate(binding.identity(), group, clientGroup,
                    20, 30, 40, (identity, groups) -> Set.of(group),
                    (identity, client) -> repository.isCurrentBinding(connection, identity, client),
                    () -> 0);
            equal(gate.authorize(binding.identity(), 20, 0), AdministrativeAccessGate.Decision.ALLOW);
            equal(repository.findByVerifiedClaims(connection, OTHER_TENANT, OBJECT).isEmpty(), true);
            equal(repository.findByVerifiedClaims(connection, TENANT, OTHER_OBJECT).isEmpty(), true);

            expectSqlState(sql, "23505", """
                    INSERT INTO adempiere.x_entra_identity_binding VALUES
                    ('00000000-0000-0000-0000-000000000001',
                     '00000000-0000-0000-0000-000000000002', 11, 40, true)
                    """);
            expectSqlState(sql, "23505", """
                    INSERT INTO adempiere.x_entra_identity_binding VALUES
                    ('00000000-0000-0000-0000-000000000003',
                     '00000000-0000-0000-0000-000000000004', 10, 40, true)
                    """);
            expectSqlState(sql, "23503", """
                    INSERT INTO adempiere.x_entra_identity_binding VALUES
                    ('00000000-0000-0000-0000-000000000003',
                     '00000000-0000-0000-0000-000000000004', 11, 99, true)
                    """);
            expectSqlState(sql, "23514", """
                    INSERT INTO adempiere.x_entra_identity_binding VALUES
                    ('00000000-0000-0000-0000-000000000000',
                     '00000000-0000-0000-0000-000000000004', 11, 40, true)
                    """);
            expectSqlState(sql, "23514", """
                    UPDATE adempiere.x_entra_identity_binding SET managed_client_id = 41
                    """);
            expectSqlState(sql, "23514", """
                    UPDATE adempiere.x_entra_identity_binding SET ad_user_id = 11
                    """);
            expectSqlState(sql, "23514", """
                    UPDATE adempiere.x_entra_identity_binding
                       SET tenant_id = '00000000-0000-0000-0000-000000000003'
                    """);
            expectSqlState(sql, "23514", """
                    UPDATE adempiere.x_entra_identity_binding
                       SET object_id = '00000000-0000-0000-0000-000000000004'
                    """);
            expectSqlState(sql, "23514", "DELETE FROM adempiere.x_entra_identity_binding");
            equal(repository.findByVerifiedClaims(connection, TENANT, OBJECT).isPresent(), true);

            sql.executeUpdate("UPDATE adempiere.x_entra_identity_binding SET is_active = false");
            equal(repository.findByVerifiedClaims(connection, TENANT, OBJECT).isEmpty(), true);
            equal(gate.authorize(binding.identity(), 20, 0),
                    AdministrativeAccessGate.Decision.BINDING_INVALID);
            sql.executeUpdate("UPDATE adempiere.x_entra_identity_binding SET is_active = true");
            sql.executeUpdate("UPDATE adempiere.ad_user SET isactive = 'N' WHERE ad_user_id = 10");
            equal(repository.findByVerifiedClaims(connection, TENANT, OBJECT).isEmpty(), true);
            equal(gate.authorize(binding.identity(), 20, 0),
                    AdministrativeAccessGate.Decision.BINDING_INVALID);
            sql.executeUpdate("UPDATE adempiere.ad_user SET isactive = 'Y' WHERE ad_user_id = 10");
            sql.executeUpdate("UPDATE adempiere.ad_client SET isactive = 'N' WHERE ad_client_id = 40");
            equal(repository.findByVerifiedClaims(connection, TENANT, OBJECT).isEmpty(), true);
            equal(gate.authorize(binding.identity(), 20, 0),
                    AdministrativeAccessGate.Decision.BINDING_INVALID);
            sql.executeUpdate("UPDATE adempiere.ad_client SET isactive = 'Y' WHERE ad_client_id = 40");
            equal(repository.findByVerifiedClaims(connection, TENANT, OBJECT).isPresent(), true);
            sql.executeUpdate("""
                    INSERT INTO adempiere.x_entra_identity_binding VALUES
                    ('00000000-0000-0000-0000-000000000003',
                     '00000000-0000-0000-0000-000000000002', 11, 41, true)
                    """);
            var other = repository.findByVerifiedClaims(connection, OTHER_TENANT, OBJECT).orElseThrow();
            equal(other.identity().userId(), 11);
            equal(other.clientId(), 41);
            try {
                repository.findByVerifiedClaims(connection, new UUID(0, 0), OBJECT);
                throw new AssertionError("Expected nil tenant to be rejected");
            } catch (IllegalArgumentException expected) {
                // Expected.
            }
        }
        Connection closed = DriverManager.getConnection(url, user, password);
        closed.close();
        try {
            repository.findByVerifiedClaims(closed, TENANT, OBJECT);
            throw new AssertionError("Expected closed database connection to fail");
        } catch (SQLException expected) {
            // Expected.
        }
        System.out.println("IdentityBindingRepository: all tests passed");
    }

    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException(name + " is required for the isolated test");
        }
        return value;
    }

    private static void expectSqlState(Statement sql, String state, String command) throws SQLException {
        try {
            sql.executeUpdate(command);
        } catch (SQLException e) {
            equal(e.getSQLState(), state);
            return;
        }
        throw new AssertionError("Expected SQL state " + state);
    }

    private static void equal(Object actual, Object expected) {
        if (!expected.equals(actual)) {
            throw new AssertionError("Expected " + expected + ", got " + actual);
        }
    }
}
