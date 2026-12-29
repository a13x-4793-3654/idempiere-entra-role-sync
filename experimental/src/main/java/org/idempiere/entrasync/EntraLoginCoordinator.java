package org.idempiere.entrasync;

import java.io.IOException;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Objects;

/**
 * Experimental callback composition. The caller must obtain the session ID
 * from a trusted server-side session and protect the returned principal.
 * This is not an iDempiere login hook or an authorization mechanism.
 */
public final class EntraLoginCoordinator {
    private final OidcTransactionRepository transactions;
    private final EntraAuthorizationCodeClient tokenClient;
    private final IdentityBindingRepository bindings;

    public EntraLoginCoordinator(OidcTransactionRepository transactions,
            EntraAuthorizationCodeClient tokenClient, IdentityBindingRepository bindings) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.tokenClient = Objects.requireNonNull(tokenClient, "tokenClient");
        this.bindings = Objects.requireNonNull(bindings, "bindings");
    }

    /**
     * Consumes the matching state, verifies the token and resolves its binding.
     * The connection must be exclusive to this operation and in auto-commit
     * mode so the binding is read from a fresh committed view.
     */
    public Principal complete(Connection connection, String serverSessionId, String state, String code)
            throws SQLException, IOException, InterruptedException {
        Objects.requireNonNull(connection, "connection");
        var transaction = transactions.consume(connection, serverSessionId, state);
        var verified = tokenClient.redeem(code, transaction);
        if (!connection.getAutoCommit()) {
            throw new SQLException("Login binding requires auto-commit");
        }
        var binding = bindings.findByVerifiedIdentity(connection, verified)
                .orElseThrow(() -> new SecurityException("No active identity binding"));
        return new Principal(binding.identity(), binding.clientId(), verified.expiresAt());
    }

    public static final class Principal {
        private final AdministrativeAccessGate.Identity identity;
        private final int clientId;
        private final Instant tokenExpiresAt;

        private Principal(AdministrativeAccessGate.Identity identity, int clientId, Instant tokenExpiresAt) {
            this.identity = identity;
            this.clientId = clientId;
            this.tokenExpiresAt = tokenExpiresAt;
        }

        public AdministrativeAccessGate.Identity identity() {
            return identity;
        }

        public int clientId() {
            return clientId;
        }

        public Instant tokenExpiresAt() {
            return tokenExpiresAt;
        }

        @Override
        public String toString() {
            return "EntraLoginPrincipal[redacted]";
        }
    }
}
