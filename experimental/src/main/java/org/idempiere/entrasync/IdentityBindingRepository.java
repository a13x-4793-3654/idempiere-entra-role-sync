package org.idempiere.entrasync;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Experimental binding lookup. The caller must first verify the claims through
 * a trusted authentication flow; this class does not authenticate anyone.
 */
public final class IdentityBindingRepository {
    private static final String FIND = """
            SELECT b.ad_user_id, b.managed_client_id
              FROM adempiere.x_entra_identity_binding b
              JOIN adempiere.ad_user u ON u.ad_user_id = b.ad_user_id
              JOIN adempiere.ad_client home ON home.ad_client_id = u.ad_client_id
              JOIN adempiere.ad_client c ON c.ad_client_id = b.managed_client_id
             WHERE b.tenant_id = ? AND b.object_id = ?
               AND b.is_active = true AND u.isactive = 'Y' AND u.islocked = 'N'
               AND home.isactive = 'Y' AND c.isactive = 'Y'
            """;

    public record Binding(AdministrativeAccessGate.Identity identity, int clientId) {
        public Binding {
            Objects.requireNonNull(identity, "identity");
            if (clientId <= 0) {
                throw new IllegalArgumentException("clientId must be positive");
            }
        }
    }

    /**
     * Low-level lookup that does not enforce connection freshness. Do not use
     * directly for authorization or a login decision.
     */
    Optional<Binding> findByVerifiedClaims(Connection connection, UUID tenantId, UUID objectId)
            throws SQLException {
        Objects.requireNonNull(connection, "connection");
        Objects.requireNonNull(tenantId, "tenantId");
        Objects.requireNonNull(objectId, "objectId");
        if (isNil(tenantId) || isNil(objectId)) {
            throw new IllegalArgumentException("tenantId and objectId must not be nil");
        }
        try (PreparedStatement statement = connection.prepareStatement(FIND)) {
            statement.setQueryTimeout(5);
            statement.setObject(1, tenantId);
            statement.setObject(2, objectId);
            try (ResultSet result = statement.executeQuery()) {
                if (!result.next()) {
                    return Optional.empty();
                }
                int userId = result.getInt(1);
                int clientId = result.getInt(2);
                Binding binding = new Binding(
                        new AdministrativeAccessGate.Identity(tenantId, objectId, userId), clientId);
                if (result.next()) {
                    throw new SQLException("Ambiguous identity binding");
                }
                return Optional.of(binding);
            }
        }
    }

    /** The caller must provide an exclusive connection with no explicit transaction. */
    public Optional<Binding> findByVerifiedIdentity(Connection connection,
            EntraIdTokenVerifier.VerifiedIdentity verified) throws SQLException {
        requireAutoCommit(connection);
        Objects.requireNonNull(verified, "verified");
        if (!verified.expiresAt().isAfter(Instant.now())) {
            throw new SecurityException("Verified identity has expired");
        }
        var binding = findByVerifiedClaims(connection, verified.tenantId(), verified.objectId());
        if (!verified.expiresAt().isAfter(Instant.now())) {
            throw new SecurityException("Verified identity has expired");
        }
        return binding;
    }

    /** The caller must provide an exclusive connection with no explicit transaction. */
    public boolean isCurrentBinding(Connection connection, AdministrativeAccessGate.Identity identity,
            int clientId) throws SQLException {
        requireAutoCommit(connection);
        Objects.requireNonNull(identity, "identity");
        if (clientId <= 0) {
            throw new IllegalArgumentException("clientId must be positive");
        }
        return findByVerifiedClaims(connection, identity.tenantId(), identity.objectId())
                .filter(binding -> binding.identity().equals(identity) && binding.clientId() == clientId)
                .isPresent();
    }

    private static void requireAutoCommit(Connection connection) throws SQLException {
        Objects.requireNonNull(connection, "connection");
        if (!connection.getAutoCommit()) {
            throw new SQLException("Authorization lookup requires auto-commit");
        }
    }

    private static boolean isNil(UUID id) {
        return id.getMostSignificantBits() == 0 && id.getLeastSignificantBits() == 0;
    }
}
