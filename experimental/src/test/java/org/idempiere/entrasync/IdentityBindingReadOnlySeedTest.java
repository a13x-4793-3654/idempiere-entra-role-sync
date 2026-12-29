package org.idempiere.entrasync;

import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.UUID;

/**
 * Runs with a read-only role against a disposable sample database.
 */
public final class IdentityBindingReadOnlySeedTest {
    public static void main(String[] args) throws Exception {
        UUID tenant = UUID.fromString("00000000-0000-0000-0000-000000000001");
        UUID object = UUID.fromString("00000000-0000-0000-0000-000000000002");
        try (var connection = DriverManager.getConnection(
                required("LAB_JDBC_URL"), required("LAB_DB_USER"), required("LAB_DB_PASSWORD"))) {
            var binding = new IdentityBindingRepository()
                    .findByVerifiedClaims(connection, tenant, object).orElseThrow();
            if (binding.identity().userId() <= 0 || binding.clientId() <= 0) {
                throw new AssertionError("Invalid sample binding");
            }
            try (var statement = connection.createStatement()) {
                try {
                    statement.executeUpdate("UPDATE adempiere.x_entra_identity_binding SET is_active = false");
                    throw new AssertionError("Expected read-only database role");
                } catch (SQLException e) {
                    if (!"42501".equals(e.getSQLState())) {
                        throw e;
                    }
                }
            }
        }
        System.out.println("IdentityBindingReadOnlySeedTest: all tests passed");
    }

    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException(name + " is required for the isolated test");
        }
        return value;
    }
}
