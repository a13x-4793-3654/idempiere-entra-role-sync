package org.idempiere.entrasync;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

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
                    VALUES (0, 0, 0, 0, 'system', 'system'),
                           (40, 0, 0, 0, 'test-a', 'test-a'),
                           (41, 0, 0, 0, 'test-b', 'test-b')
                    """);
            sql.executeUpdate("""
                    INSERT INTO adempiere.ad_user
                      (ad_user_id, ad_client_id, ad_org_id, createdby, updatedby, name)
                    VALUES (10, 40, 0, 0, 0, 'test-a'),
                           (11, 41, 0, 0, 0, 'test-a')
                    """);
            sql.executeUpdate("""
                    INSERT INTO adempiere.x_entra_identity_binding
                        (tenant_id, object_id, ad_user_id, managed_client_id)
                    VALUES ('00000000-0000-0000-0000-000000000001',
                            '00000000-0000-0000-0000-000000000002', 10, 40)
                    """);
            sql.executeUpdate("""
                    INSERT INTO adempiere.ad_role (ad_role_id, ad_client_id, isaccessallorgs)
                    VALUES (20, 0, 'Y'), (30, 40, 'Y')
                    """);
            sql.executeUpdate("""
                    INSERT INTO adempiere.ad_user_roles (ad_user_id, ad_role_id, ad_client_id)
                    VALUES (10, 20, 0), (11, 30, 40)
                    """);

            var binding = repository.findByVerifiedClaims(connection, TENANT, OBJECT).orElseThrow();
            var verified = EntraIdTokenVerifierTest.verifiedIdentity(TENANT, OBJECT);
            equal(repository.findByVerifiedIdentity(connection, verified).orElseThrow(), binding);
            equal(binding.identity(), new AdministrativeAccessGate.Identity(TENANT, OBJECT, 10));
            equal(binding.clientId(), 40);
            equal(repository.isCurrentBinding(connection, binding.identity(), 40), true);
            equal(repository.isCurrentBinding(connection, binding.identity(), 41), false);
            equal(repository.isCurrentBinding(connection,
                    new AdministrativeAccessGate.Identity(TENANT, OBJECT, 11), 40), false);
            var group = UUID.fromString("00000000-0000-0000-0000-000000000005");
            var clientGroup = UUID.fromString("00000000-0000-0000-0000-000000000006");
            var roles = new BoundRoleRepository();
            equal(roles.isAssigned(connection, binding.identity(), 40, 20, 0), true);
            equal(roles.isAssigned(connection, binding.identity(), 40, 30, 40), false);
            equal(roles.isAssigned(connection,
                    new AdministrativeAccessGate.Identity(TENANT, OBJECT, 11), 40, 30, 40), false);
            equal(roles.isAssigned(connection, binding.identity(), 41, 20, 0), false);
            equal(roles.isAssigned(connection, binding.identity(), 40, 20, 40), false);
            var gate = new AdministrativeAccessGate(binding.identity(), group, clientGroup,
                    20, 30, 40, (identity, groups) -> Set.of(group),
                    (identity, client) -> repository.isCurrentBinding(connection, identity, client),
                    (identity, managed, role, client) ->
                            roles.isAssigned(connection, identity, managed, role, client),
                    () -> 0);
            equal(gate.authorize(binding.identity(), 20, 0), AdministrativeAccessGate.Decision.ALLOW);
            equal(gate.authorize(binding.identity(), 30, 40),
                    AdministrativeAccessGate.Decision.ROLE_NOT_ASSIGNED);
            connection.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
            connection.setAutoCommit(false);
            try {
                expectAutoCommitRequired(() -> repository.isCurrentBinding(connection, binding.identity(), 40));
                expectAutoCommitRequired(() -> repository.findByVerifiedIdentity(connection, verified));
                expectAutoCommitRequired(() -> roles.isAssigned(connection, binding.identity(), 40, 20, 0));
                equal(gate.authorize(binding.identity(), 20, 0),
                        AdministrativeAccessGate.Decision.BINDING_UNAVAILABLE);
                var roleGate = new AdministrativeAccessGate(binding.identity(), group, clientGroup,
                        20, 30, 40, (identity, groups) -> Set.of(group),
                        (identity, client) -> true,
                        (identity, managed, role, client) ->
                                roles.isAssigned(connection, identity, managed, role, client),
                        () -> 0);
                equal(roleGate.authorize(binding.identity(), 20, 0),
                        AdministrativeAccessGate.Decision.ROLE_ASSIGNMENT_UNAVAILABLE);
            } finally {
                connection.rollback();
                connection.setAutoCommit(true);
                connection.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
            }
            try (Connection writer = DriverManager.getConnection(url, user, password);
                    Statement changes = writer.createStatement()) {
                connection.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
                connection.setAutoCommit(false);
                try {
                    try (var snapshot = connection.createStatement();
                            var result = snapshot.executeQuery("SELECT count(*) FROM adempiere.ad_user_roles")) {
                        if (!result.next()) throw new AssertionError("Snapshot was not established");
                    }
                    changes.executeUpdate("UPDATE adempiere.ad_user_roles SET isactive='N' WHERE ad_user_id=10");
                    expectAutoCommitRequired(() -> roles.isAssigned(connection, binding.identity(), 40, 20, 0));
                } finally {
                    connection.rollback();
                    connection.setAutoCommit(true);
                    connection.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
                }
                equal(roles.isAssigned(connection, binding.identity(), 40, 20, 0), false);
                changes.executeUpdate("UPDATE adempiere.ad_user_roles SET isactive='Y' WHERE ad_user_id=10");
                changes.executeUpdate("UPDATE adempiere.x_entra_identity_binding SET is_active=false");
                equal(repository.isCurrentBinding(connection, binding.identity(), 40), false);
                changes.executeUpdate("UPDATE adempiere.x_entra_identity_binding SET is_active=true");
                sql.execute("BEGIN ISOLATION LEVEL REPEATABLE READ");
                try {
                    if (!connection.getAutoCommit()) throw new AssertionError("Unexpected JDBC auto-commit state");
                    try (var result = sql.executeQuery("SELECT count(*) FROM adempiere.ad_user_roles")) {
                        if (!result.next()) throw new AssertionError("Snapshot was not established");
                    }
                    changes.executeUpdate("UPDATE adempiere.ad_user_roles SET isactive='N' WHERE ad_user_id=10");
                    expectIdleConnection(() -> repository.isCurrentBinding(connection, binding.identity(), 40));
                    expectIdleConnection(() -> repository.findByVerifiedIdentity(connection, verified));
                    expectIdleConnection(() -> roles.isAssigned(connection, binding.identity(), 40, 20, 0));
                    equal(gate.authorize(binding.identity(), 20, 0),
                            AdministrativeAccessGate.Decision.BINDING_UNAVAILABLE);
                } finally {
                    sql.execute("ROLLBACK");
                }
                equal(roles.isAssigned(connection, binding.identity(), 40, 20, 0), false);
                changes.executeUpdate("UPDATE adempiere.ad_user_roles SET isactive='Y' WHERE ad_user_id=10");
            }
            sql.executeUpdate("UPDATE adempiere.ad_user_roles SET isactive='N' WHERE ad_user_id=10");
            equal(gate.authorize(binding.identity(), 20, 0),
                    AdministrativeAccessGate.Decision.ROLE_NOT_ASSIGNED);
            sql.executeUpdate("UPDATE adempiere.ad_user_roles SET isactive='Y' WHERE ad_user_id=10");
            sql.executeUpdate("UPDATE adempiere.ad_role SET isaccessallorgs='N' WHERE ad_role_id=20");
            equal(roles.isAssigned(connection, binding.identity(), 40, 20, 0), false);
            sql.executeUpdate("INSERT INTO adempiere.ad_role_orgaccess VALUES (20, 'Y')");
            equal(roles.isAssigned(connection, binding.identity(), 40, 20, 0), true);
            sql.executeUpdate("UPDATE adempiere.ad_role SET roletype='W' WHERE ad_role_id=20");
            equal(roles.isAssigned(connection, binding.identity(), 40, 20, 0), false);
            sql.executeUpdate("UPDATE adempiere.ad_role SET roletype=NULL WHERE ad_role_id=20");
            sql.executeUpdate("UPDATE adempiere.ad_user SET islocked='Y' WHERE ad_user_id=10");
            equal(roles.isAssigned(connection, binding.identity(), 40, 20, 0), false);
            equal(repository.findByVerifiedClaims(connection, TENANT, OBJECT).isEmpty(), true);
            equal(gate.authorize(binding.identity(), 20, 0),
                    AdministrativeAccessGate.Decision.BINDING_INVALID);
            sql.executeUpdate("UPDATE adempiere.ad_user SET islocked='N' WHERE ad_user_id=10");
            sql.executeUpdate("UPDATE adempiere.ad_user SET ad_client_id=41 WHERE ad_user_id=10");
            sql.executeUpdate("UPDATE adempiere.ad_client SET isactive='N' WHERE ad_client_id=41");
            equal(repository.findByVerifiedClaims(connection, TENANT, OBJECT).isEmpty(), true);
            equal(gate.authorize(binding.identity(), 20, 0),
                    AdministrativeAccessGate.Decision.BINDING_INVALID);
            sql.executeUpdate("UPDATE adempiere.ad_client SET isactive='Y' WHERE ad_client_id=41");
            sql.executeUpdate("UPDATE adempiere.ad_user SET ad_client_id=40 WHERE ad_user_id=10");
            sql.executeUpdate("UPDATE adempiere.ad_role SET ismasterrole='Y' WHERE ad_role_id=20");
            equal(roles.isAssigned(connection, binding.identity(), 40, 20, 0), false);
            sql.executeUpdate("UPDATE adempiere.ad_role SET ismasterrole='N' WHERE ad_role_id=20");
            sql.executeUpdate("UPDATE adempiere.ad_role SET isactive='N' WHERE ad_role_id=20");
            equal(roles.isAssigned(connection, binding.identity(), 40, 20, 0), false);
            sql.executeUpdate("UPDATE adempiere.ad_role SET isactive='Y' WHERE ad_role_id=20");
            sql.executeUpdate("UPDATE adempiere.ad_client SET authenticationtype='APO' WHERE ad_client_id=0");
            equal(roles.isAssigned(connection, binding.identity(), 40, 20, 0), false);
            sql.executeUpdate("UPDATE adempiere.ad_client SET authenticationtype='SSO' WHERE ad_client_id=0");
            sql.executeUpdate("UPDATE adempiere.ad_user SET authenticationtype='APO' WHERE ad_user_id=10");
            equal(roles.isAssigned(connection, binding.identity(), 40, 20, 0), false);
            sql.executeUpdate("UPDATE adempiere.ad_user SET authenticationtype=NULL WHERE ad_user_id=10");
            sql.executeUpdate("UPDATE adempiere.ad_user SET password=NULL WHERE ad_user_id=10");
            equal(roles.isAssigned(connection, binding.identity(), 40, 20, 0), false);
            sql.executeUpdate("UPDATE adempiere.ad_user SET password='fixture-only' WHERE ad_user_id=10");
            sql.executeUpdate("UPDATE adempiere.ad_role_orgaccess SET isactive='N' WHERE ad_role_id=20");
            sql.executeUpdate("UPDATE adempiere.ad_role SET isuseuserorgaccess='Y' WHERE ad_role_id=20");
            equal(roles.isAssigned(connection, binding.identity(), 40, 20, 0), false);
            sql.executeUpdate("INSERT INTO adempiere.ad_user_orgaccess VALUES (10, 'Y')");
            equal(roles.isAssigned(connection, binding.identity(), 40, 20, 0), true);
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
            equal(repository.findByVerifiedIdentity(connection, verified).isEmpty(), true);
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
            try (Connection blocker = DriverManager.getConnection(url, user, password);
                    Statement lock = blocker.createStatement()) {
                blocker.setAutoCommit(false);
                try {
                    lock.execute("LOCK TABLE adempiere.ad_user IN ACCESS EXCLUSIVE MODE");
                    expectQueryTimeout(() -> repository.findByVerifiedClaims(connection, TENANT, OBJECT));
                    expectQueryTimeout(() -> roles.isAssigned(connection, binding.identity(), 40, 20, 0));
                } finally {
                    blocker.rollback();
                }
            }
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

    private static void expectQueryTimeout(SqlOperation operation) throws SQLException {
        long start = System.nanoTime();
        try {
            operation.run();
        } catch (SQLException e) {
            equal(e.getSQLState(), "57014");
            if (System.nanoTime() - start > TimeUnit.SECONDS.toNanos(15)) {
                throw new AssertionError("Blocked database query exceeded its time limit");
            }
            return;
        }
        throw new AssertionError("Expected a blocked database query to time out");
    }

    private static void expectAutoCommitRequired(SqlOperation operation) throws SQLException {
        try {
            operation.run();
        } catch (SQLException expected) {
            if (!"Authorization lookup requires auto-commit".equals(expected.getMessage())) {
                throw expected;
            }
            return;
        }
        throw new AssertionError("Expected a transactional authorization lookup to fail");
    }

    private static void expectIdleConnection(SqlOperation operation) throws SQLException {
        try {
            operation.run();
        } catch (SQLException expected) {
            if (!"Authorization lookup requires an idle PostgreSQL connection".equals(expected.getMessage())) {
                throw expected;
            }
            return;
        }
        throw new AssertionError("Expected an explicit PostgreSQL transaction to be rejected");
    }

    @FunctionalInterface
    private interface SqlOperation {
        void run() throws SQLException;
    }

    private static void equal(Object actual, Object expected) {
        if (!expected.equals(actual)) {
            throw new AssertionError("Expected " + expected + ", got " + actual);
        }
    }
}
