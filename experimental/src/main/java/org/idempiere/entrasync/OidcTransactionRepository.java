package org.idempiere.entrasync;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Base64;
import java.util.Objects;
import java.util.UUID;

/**
 * Experimental PostgreSQL-backed, single-use OIDC state and nonce. The session
 * ID and redirect URI must come from the server, not from callback parameters.
 */
public final class OidcTransactionRepository {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String BEGIN = """
            INSERT INTO adempiere.x_entra_oidc_transaction
                (session_hash, state_hash, nonce, code_verifier,
                 tenant_id, client_id, redirect_uri, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, clock_timestamp() + interval '5 minutes')
            ON CONFLICT (session_hash) DO UPDATE SET
                state_hash = EXCLUDED.state_hash, nonce = EXCLUDED.nonce,
                code_verifier = EXCLUDED.code_verifier,
                tenant_id = EXCLUDED.tenant_id, client_id = EXCLUDED.client_id,
                redirect_uri = EXCLUDED.redirect_uri, expires_at = EXCLUDED.expires_at
            """;
    private static final String CONSUME = """
            DELETE FROM adempiere.x_entra_oidc_transaction
             WHERE session_hash = ? AND state_hash = ?
            RETURNING nonce, code_verifier, tenant_id, client_id, redirect_uri, expires_at,
                      expires_at > clock_timestamp()
            """;
    private static final String DELETE_EXPIRED = """
            DELETE FROM adempiere.x_entra_oidc_transaction
             WHERE expires_at <= clock_timestamp()
               AND session_hash IN (
                   SELECT session_hash FROM adempiere.x_entra_oidc_transaction
                    WHERE expires_at <= clock_timestamp()
                    ORDER BY expires_at LIMIT ?
               )
            """;

    public static final class Challenge {
        private final UUID tenantId;
        private final UUID clientId;
        private final URI redirectUri;
        private final String state;
        private final String nonce;
        private final String codeChallenge;

        private Challenge(UUID tenantId, UUID clientId, URI redirectUri,
                String state, String nonce, String codeChallenge) {
            this.tenantId = tenantId;
            this.clientId = clientId;
            this.redirectUri = redirectUri;
            this.state = state;
            this.nonce = nonce;
            this.codeChallenge = codeChallenge;
        }

        public String state() {
            return state;
        }

        public String nonce() {
            return nonce;
        }

        public String codeChallenge() {
            return codeChallenge;
        }

        public URI authorizationUri() {
            return URI.create("https://login.microsoftonline.com/" + tenantId
                    + "/oauth2/v2.0/authorize?client_id=" + encode(clientId.toString())
                    + "&response_type=code&redirect_uri=" + encode(redirectUri.toASCIIString())
                    + "&response_mode=query&scope=openid&state=" + encode(state)
                    + "&nonce=" + encode(nonce) + "&code_challenge=" + encode(codeChallenge)
                    + "&code_challenge_method=S256");
        }

        @Override
        public String toString() {
            return "OidcChallenge[redacted]";
        }
    }

    public Challenge begin(Connection connection, String sessionId, UUID tenantId,
            UUID clientId, URI redirectUri) throws SQLException {
        requireAutoCommit(connection);
        byte[] sessionHash = hashSession(sessionId);
        requireId(tenantId);
        requireId(clientId);
        Objects.requireNonNull(redirectUri, "redirectUri");
        if (!validRedirect(redirectUri)) {
            throw new IllegalArgumentException("Invalid configured redirect URI");
        }
        String state = randomValue();
        String nonce = randomValue();
        String codeVerifier = randomValue();
        String codeChallenge = Base64.getUrlEncoder().withoutPadding().encodeToString(hash(codeVerifier));
        try (var statement = connection.prepareStatement(BEGIN)) {
            statement.setQueryTimeout(5);
            statement.setBytes(1, sessionHash);
            statement.setBytes(2, hash(state));
            statement.setString(3, nonce);
            statement.setString(4, codeVerifier);
            statement.setObject(5, tenantId);
            statement.setObject(6, clientId);
            statement.setString(7, redirectUri.toASCIIString());
            if (statement.executeUpdate() != 1) {
                throw new SQLException("OIDC transaction was not saved");
            }
        }
        return new Challenge(tenantId, clientId, redirectUri, state, nonce, codeChallenge);
    }

    public ConsumedTransaction consume(Connection connection, String sessionId, String returnedState)
            throws SQLException {
        requireAutoCommit(connection);
        byte[] sessionHash = hashSession(sessionId);
        if (returnedState == null || !returnedState.matches("[A-Za-z0-9_-]{43}")) {
            throw new SecurityException("Invalid OIDC transaction");
        }
        try (var statement = connection.prepareStatement(CONSUME)) {
            statement.setQueryTimeout(5);
            statement.setBytes(1, sessionHash);
            statement.setBytes(2, hash(returnedState));
            try (var result = statement.executeQuery()) {
                if (!result.next()) {
                    throw new SecurityException("Invalid OIDC transaction");
                }
                String nonce = result.getString(1);
                String codeVerifier = result.getString(2);
                UUID tenant = result.getObject(3, UUID.class);
                UUID client = result.getObject(4, UUID.class);
                URI redirect = URI.create(result.getString(5));
                Instant expires = result.getTimestamp(6).toInstant();
                boolean unexpired = result.getBoolean(7);
                if (result.next() || !unexpired || !expires.isAfter(Instant.now())
                        || nonce == null || !nonce.matches("[A-Za-z0-9_-]{43}")
                        || codeVerifier == null || !codeVerifier.matches("[A-Za-z0-9_-]{43}")
                        || tenant == null || client == null || !validRedirect(redirect)) {
                    throw new SecurityException("Expired or invalid OIDC transaction");
                }
                return new ConsumedTransaction(tenant, client, redirect, nonce, codeVerifier, expires);
            }
        }
    }

    public int deleteExpired(Connection connection, int maxRows) throws SQLException {
        requireAutoCommit(connection);
        if (maxRows <= 0 || maxRows > 1000) {
            throw new IllegalArgumentException("Invalid cleanup batch size");
        }
        try (var statement = connection.prepareStatement(DELETE_EXPIRED)) {
            statement.setQueryTimeout(5);
            statement.setInt(1, maxRows);
            return statement.executeUpdate();
        }
    }

    private static boolean validRedirect(URI redirect) {
        return "https".equalsIgnoreCase(redirect.getScheme()) && redirect.getHost() != null
                && redirect.getUserInfo() == null && redirect.getFragment() == null
                && redirect.toASCIIString().length() <= 2048;
    }

    private static void requireAutoCommit(Connection connection) throws SQLException {
        Objects.requireNonNull(connection, "connection");
        if (!connection.getAutoCommit()) {
            throw new SQLException("OIDC transactions require auto-commit");
        }
    }

    private static byte[] hashSession(String sessionId) {
        if (sessionId == null || sessionId.isBlank() || sessionId.length() > 1024) {
            throw new IllegalArgumentException("Invalid server session");
        }
        return hash(sessionId);
    }

    private static byte[] hash(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String randomValue() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static void requireId(UUID id) {
        Objects.requireNonNull(id, "id");
        if (id.getMostSignificantBits() == 0 && id.getLeastSignificantBits() == 0) {
            throw new IllegalArgumentException("Nil ID");
        }
    }

    public static final class ConsumedTransaction {
        private final UUID tenantId;
        private final UUID clientId;
        private final URI redirectUri;
        private final String nonce;
        private final String codeVerifier;
        private final Instant expiresAt;
        private boolean used;
        private boolean verifierRetrieved;

        private ConsumedTransaction(UUID tenantId, UUID clientId, URI redirectUri,
                String nonce, String codeVerifier, Instant expiresAt) {
            this.tenantId = tenantId;
            this.clientId = clientId;
            this.redirectUri = redirectUri;
            this.nonce = nonce;
            this.codeVerifier = codeVerifier;
            this.expiresAt = expiresAt;
        }

        public URI redirectUri() {
            return redirectUri;
        }

        synchronized String consumeCodeVerifier(UUID expectedTenant, UUID expectedClient) {
            if (used || verifierRetrieved || !tenantId.equals(expectedTenant)
                    || !clientId.equals(expectedClient) || !expiresAt.isAfter(Instant.now())) {
                throw new SecurityException("Invalid OIDC transaction");
            }
            verifierRetrieved = true;
            return codeVerifier;
        }

        synchronized String consumeNonce(UUID expectedTenant, UUID expectedClient) {
            if (used || !verifierRetrieved || !tenantId.equals(expectedTenant)
                    || !clientId.equals(expectedClient) || !expiresAt.isAfter(Instant.now())) {
                throw new SecurityException("Invalid OIDC transaction");
            }
            used = true;
            return nonce;
        }

        boolean isUnexpired() {
            return expiresAt.isAfter(Instant.now());
        }
    }
}
