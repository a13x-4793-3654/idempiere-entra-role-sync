package org.idempiere.entrasync;

import java.sql.DriverManager;
import java.util.UUID;

/**
 * Runs only against a disposable sample database with the experimental schema.
 */
public final class IdentityBindingSeedTest {
    public static void main(String[] args) throws Exception {
        UUID tenant = UUID.fromString("00000000-0000-0000-0000-000000000001");
        UUID object = UUID.fromString("00000000-0000-0000-0000-000000000002");
        try (var connection = DriverManager.getConnection(
                required("LAB_JDBC_URL"), required("LAB_DB_USER"), required("LAB_DB_PASSWORD"))) {
            connection.setAutoCommit(false);
            try {
                int userId;
                int clientId;
                try (var query = connection.prepareStatement("""
                        SELECT u.ad_user_id, c.ad_client_id
                          FROM adempiere.ad_user u
                          JOIN adempiere.ad_client c ON c.ad_client_id = u.ad_client_id
                         WHERE u.ad_user_id > 0 AND c.ad_client_id > 0
                           AND u.isactive = 'Y' AND u.islocked = 'N' AND c.isactive = 'Y'
                         ORDER BY u.ad_user_id
                         LIMIT 1
                        """);
                        var result = query.executeQuery()) {
                    if (!result.next()) {
                        throw new IllegalStateException("No active sample user and client");
                    }
                    userId = result.getInt(1);
                    clientId = result.getInt(2);
                }
                try (var insert = connection.prepareStatement("""
                        INSERT INTO adempiere.x_entra_identity_binding
                            (tenant_id, object_id, ad_user_id, managed_client_id)
                        VALUES (?, ?, ?, ?)
                        """)) {
                    insert.setObject(1, tenant);
                    insert.setObject(2, object);
                    insert.setInt(3, userId);
                    insert.setInt(4, clientId);
                    insert.executeUpdate();
                }
                var repository = new IdentityBindingRepository();
                var binding = repository.findByVerifiedClaims(connection, tenant, object).orElseThrow();
                if (binding.identity().userId() != userId || binding.clientId() != clientId) {
                    throw new AssertionError("Unexpected identity binding");
                }
                try (var disable = connection.prepareStatement("""
                        UPDATE adempiere.x_entra_identity_binding SET is_active = false
                         WHERE tenant_id = ? AND object_id = ?
                        """)) {
                    disable.setObject(1, tenant);
                    disable.setObject(2, object);
                    disable.executeUpdate();
                }
                if (repository.findByVerifiedClaims(connection, tenant, object).isPresent()) {
                    throw new AssertionError("Inactive identity binding was returned");
                }
            } finally {
                connection.rollback();
            }
        }
        System.out.println("IdentityBindingSeedTest: all tests passed");
    }

    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException(name + " is required for the isolated test");
        }
        return value;
    }
}
