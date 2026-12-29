package org.idempiere.entrasync;

import java.net.URI;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Date;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.pkce.CodeChallenge;
import com.nimbusds.oauth2.sdk.pkce.CodeChallengeMethod;
import com.nimbusds.oauth2.sdk.pkce.CodeVerifier;

public final class OidcTransactionRepositoryTest {
    private static final UUID TENANT = UUID.fromString("00000000-0000-0000-0000-000000000001");
    private static final UUID CLIENT = UUID.fromString("00000000-0000-0000-0000-000000000002");
    private static final UUID OBJECT = UUID.fromString("00000000-0000-0000-0000-000000000003");
    private static final URI REDIRECT = URI.create("https://example.invalid/webui");
    private static final String SESSION = "fixture-server-session";

    public static void main(String[] args) throws Exception {
        String url = required("LAB_JDBC_URL");
        String user = required("LAB_DB_USER");
        String password = required("LAB_DB_PASSWORD");
        var repository = new OidcTransactionRepository();
        try (var connection = DriverManager.getConnection(url, user, password)) {
            var first = repository.begin(connection, SESSION, TENANT, CLIENT, REDIRECT);
            if (first.state().equals(first.nonce()) || first.toString().contains(first.state())) {
                throw new AssertionError("Invalid challenge");
            }
            URI authorization = first.authorizationUri();
            if (!"https".equals(authorization.getScheme())
                    || !"login.microsoftonline.com".equals(authorization.getHost())
                    || !("/" + TENANT + "/oauth2/v2.0/authorize").equals(authorization.getPath())) {
                throw new AssertionError("Unexpected authorization endpoint");
            }
            var parameters = new java.util.HashMap<String, String>();
            for (String pair : authorization.getRawQuery().split("&")) {
                String[] parts = pair.split("=", 2);
                if (parts.length != 2 || parameters.putIfAbsent(
                        java.net.URLDecoder.decode(parts[0], java.nio.charset.StandardCharsets.UTF_8),
                        java.net.URLDecoder.decode(parts[1], java.nio.charset.StandardCharsets.UTF_8)) != null) {
                    throw new AssertionError("Invalid authorization parameters");
                }
            }
            if (!first.state().equals(parameters.get("state"))
                    || !first.nonce().equals(parameters.get("nonce"))
                    || !first.codeChallenge().equals(parameters.get("code_challenge"))
                    || !"S256".equals(parameters.get("code_challenge_method"))
                    || !CLIENT.toString().equals(parameters.get("client_id"))
                    || !REDIRECT.toString().equals(parameters.get("redirect_uri"))
                    || !"code".equals(parameters.get("response_type"))
                    || !"openid".equals(parameters.get("scope"))) {
                throw new AssertionError("Invalid authorization request");
            }
            rejects(() -> repository.consume(connection, "different-session", first.state()));
            rejects(() -> repository.consume(connection, SESSION, "wrong"));
            var consumed = repository.consume(connection, SESSION, first.state());
            if (!REDIRECT.equals(consumed.redirectUri())) {
                throw new AssertionError("Unexpected redirect");
            }
            String challenge = CodeChallenge.compute(CodeChallengeMethod.S256,
                    new CodeVerifier(consumed.consumeCodeVerifier(TENANT, CLIENT))).getValue();
            if (!first.codeChallenge().equals(challenge)) {
                throw new AssertionError("PKCE challenge does not match verifier");
            }
            rejects(() -> consumed.consumeCodeVerifier(TENANT, CLIENT));
            rejects(() -> repository.consume(connection, SESSION, first.state()));

            var key = new RSAKeyGenerator(2048).keyID("fixture").generate();
            long now = System.currentTimeMillis();
            var claims = new JWTClaimsSet.Builder()
                    .issuer("https://login.microsoftonline.com/" + TENANT + "/v2.0")
                    .subject("fixture-subject").audience(CLIENT.toString()).issueTime(new Date(now))
                    .expirationTime(new Date(now + 600000)).claim("nonce", first.nonce())
                    .claim("tid", TENANT.toString()).claim("oid", OBJECT.toString()).claim("ver", "2.0");
            var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("fixture").build(),
                    claims.build());
            jwt.sign(new RSASSASigner(key));
            var verifier = new EntraIdTokenVerifier(TENANT, CLIENT, new JWKSet(key.toPublicJWK()));
            if (!OBJECT.equals(verifier.verify(jwt.serialize(), consumed).objectId())) {
                throw new AssertionError("Unexpected verified object ID");
            }
            rejects(() -> verifier.verify(jwt.serialize(), consumed));
            rejects(() -> consumed.consumeCodeVerifier(TENANT, CLIENT));

            var old = repository.begin(connection, SESSION, TENANT, CLIENT, REDIRECT);
            var current = repository.begin(connection, SESSION, TENANT, CLIENT, REDIRECT);
            rejects(() -> repository.consume(connection, SESSION, old.state()));
            repository.consume(connection, SESSION, current.state());

            var expired = repository.begin(connection, SESSION, TENANT, CLIENT, REDIRECT);
            try (var statement = connection.createStatement()) {
                statement.executeUpdate("UPDATE adempiere.x_entra_oidc_transaction "
                        + "SET expires_at = clock_timestamp() - interval '1 second'");
            }
            rejects(() -> repository.consume(connection, SESSION, expired.state()));
            rejects(() -> repository.consume(connection, SESSION, expired.state()));

            repository.begin(connection, "expired-one", TENANT, CLIENT, REDIRECT);
            repository.begin(connection, "expired-two", TENANT, CLIENT, REDIRECT);
            try (var statement = connection.createStatement()) {
                statement.executeUpdate("UPDATE adempiere.x_entra_oidc_transaction "
                        + "SET expires_at = clock_timestamp() - interval '1 second'");
            }
            var live = repository.begin(connection, "live-session", TENANT, CLIENT, REDIRECT);
            if (repository.deleteExpired(connection, 1) != 1
                    || repository.deleteExpired(connection, 1) != 1
                    || repository.deleteExpired(connection, 1) != 0) {
                throw new AssertionError("Unexpected expired transaction cleanup");
            }
            repository.consume(connection, "live-session", live.state());

            connection.setAutoCommit(false);
            try {
                repository.begin(connection, SESSION, TENANT, CLIENT, REDIRECT);
                throw new AssertionError("Expected auto-commit requirement");
            } catch (SQLException expected) {
                connection.rollback();
            } finally {
                connection.setAutoCommit(true);
            }

            var explicit = repository.begin(connection, SESSION, TENANT, CLIENT, REDIRECT);
            try (var statement = connection.createStatement()) {
                statement.execute("BEGIN");
                try {
                    if (!connection.getAutoCommit()) throw new AssertionError("Unexpected JDBC auto-commit state");
                    expectIdleConnection(() -> repository.begin(connection, "another-session", TENANT, CLIENT, REDIRECT));
                    expectIdleConnection(() -> repository.consume(connection, SESSION, explicit.state()));
                    expectIdleConnection(() -> repository.deleteExpired(connection, 1));
                } finally {
                    statement.execute("ROLLBACK");
                }
            }
            repository.consume(connection, SESSION, explicit.state());

            var concurrent = repository.begin(connection, SESSION, TENANT, CLIENT, REDIRECT);
            var executor = Executors.newFixedThreadPool(2);
            var start = new CountDownLatch(1);
            try {
                var one = executor.submit(() -> consumeOnce(url, user, password, repository,
                        concurrent.state(), start));
                var two = executor.submit(() -> consumeOnce(url, user, password, repository,
                        concurrent.state(), start));
                start.countDown();
                if ((one.get(10, TimeUnit.SECONDS) ? 1 : 0) + (two.get(10, TimeUnit.SECONDS) ? 1 : 0) != 1) {
                    throw new AssertionError("Concurrent callbacks must consume exactly once");
                }
            } finally {
                executor.shutdownNow();
            }

            var pending = repository.begin(connection, SESSION, TENANT, CLIENT, REDIRECT);
            try (var blocker = DriverManager.getConnection(url, user, password);
                    var lock = blocker.createStatement()) {
                blocker.setAutoCommit(false);
                try {
                    lock.execute("LOCK TABLE adempiere.x_entra_oidc_transaction IN ACCESS EXCLUSIVE MODE");
                    expectQueryTimeout(() -> repository.begin(connection, "blocked", TENANT, CLIENT, REDIRECT));
                    expectQueryTimeout(() -> repository.consume(connection, SESSION, pending.state()));
                    expectQueryTimeout(() -> repository.deleteExpired(connection, 1));
                } finally {
                    blocker.rollback();
                }
            }
            repository.consume(connection, SESSION, pending.state());
        }
        System.out.println("OidcTransactionRepository: all tests passed");
    }

    private static boolean consumeOnce(String url, String user, String password,
            OidcTransactionRepository repository, String state, CountDownLatch start) throws Exception {
        try (var connection = DriverManager.getConnection(url, user, password)) {
            if (!start.await(5, TimeUnit.SECONDS)) {
                throw new IllegalStateException("Test timed out");
            }
            try {
                repository.consume(connection, SESSION, state);
                return true;
            } catch (SecurityException expected) {
                return false;
            }
        }
    }

    private static void rejects(Checked action) throws Exception {
        try {
            action.run();
        } catch (SecurityException expected) {
            return;
        }
        throw new AssertionError("Expected rejection");
    }

    private static void expectQueryTimeout(Checked action) throws Exception {
        long start = System.nanoTime();
        try {
            action.run();
        } catch (SQLException expected) {
            if (!"57014".equals(expected.getSQLState())
                    || System.nanoTime() - start > TimeUnit.SECONDS.toNanos(15)) {
                throw new AssertionError("Blocked database query did not time out as expected", expected);
            }
            return;
        }
        throw new AssertionError("Expected a blocked database query to time out");
    }

    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException(name + " is required for the isolated test");
        }
        return value;
    }

    private static void expectIdleConnection(Checked operation) throws Exception {
        try {
            operation.run();
        } catch (SQLException expected) {
            if (!"OIDC transaction requires an idle PostgreSQL connection".equals(expected.getMessage())) {
                throw expected;
            }
            return;
        }
        throw new AssertionError("Expected an explicit PostgreSQL transaction to be rejected");
    }

    @FunctionalInterface
    private interface Checked {
        void run() throws Exception;
    }
}
