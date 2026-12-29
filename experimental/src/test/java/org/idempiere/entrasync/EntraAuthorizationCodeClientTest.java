package org.idempiere.entrasync;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.sql.DriverManager;
import java.sql.Connection;
import java.time.Duration;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import javax.servlet.http.HttpSession;

import org.adempiere.util.ServerContext;
import org.compiere.util.Env;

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
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

public final class EntraAuthorizationCodeClientTest {
    private static final UUID TENANT = UUID.fromString("00000000-0000-0000-0000-000000000001");
    private static final UUID CLIENT = UUID.fromString("00000000-0000-0000-0000-000000000002");
    private static final UUID OBJECT = UUID.fromString("00000000-0000-0000-0000-000000000003");
    private static final UUID UNBOUND_OBJECT = UUID.fromString("00000000-0000-0000-0000-000000000007");
    private static final URI REDIRECT = URI.create("https://example.invalid/webui");
    private static final String SECRET = "fixture+secret &=";
    private static final String SESSION = "fixture-server-session";

    public static void main(String[] args) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        char[] password = required("LAB_KEYSTORE_PASSWORD").toCharArray();
        try (var input = Files.newInputStream(Path.of(required("LAB_KEYSTORE")))) {
            store.load(input, password);
        }
        KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(store, password);
        TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(store);
        SSLContext serverContext = SSLContext.getInstance("TLS");
        serverContext.init(keys.getKeyManagers(), null, null);
        SSLContext clientContext = SSLContext.getInstance("TLS");
        clientContext.init(null, trust.getTrustManagers(), null);
        var executor = Executors.newFixedThreadPool(2);
        var server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(serverContext));
        server.setExecutor(executor);
        var key = new RSAKeyGenerator(2048).keyID("fixture").generate();
        AtomicReference<String> mode = new AtomicReference<>("valid");
        AtomicReference<OidcTransactionRepository.Challenge> expected = new AtomicReference<>();
        AtomicInteger requests = new AtomicInteger();
        AtomicInteger redirects = new AtomicInteger();
        server.createContext("/token", exchange -> {
            String scenario = mode.get();
            try (exchange) {
                requests.incrementAndGet();
                if ("redirect".equals(scenario)) {
                    exchange.getResponseHeaders().set("Location", "/redirect-target");
                    exchange.sendResponseHeaders(302, -1);
                    return;
                }
                if ("status".equals(scenario)) {
                    exchange.sendResponseHeaders(403, -1);
                    return;
                }
                if ("slow-body".equals(scenario)) {
                    exchange.sendResponseHeaders(200, 2);
                    exchange.getResponseBody().write('{');
                    exchange.getResponseBody().flush();
                    Thread.sleep(1500);
                    exchange.getResponseBody().write('}');
                    return;
                }
                Map<String, String> form = parseForm(new String(exchange.getRequestBody().readAllBytes(),
                        StandardCharsets.UTF_8));
                String challenge = CodeChallenge.compute(CodeChallengeMethod.S256,
                        new CodeVerifier(form.get("code_verifier"))).getValue();
                if (!"POST".equals(exchange.getRequestMethod())
                        || !CLIENT.toString().equals(form.get("client_id"))
                        || !SECRET.equals(form.get("client_secret"))
                        || !"authorization_code".equals(form.get("grant_type"))
                        || !"fixture-code".equals(form.get("code"))
                        || !REDIRECT.toString().equals(form.get("redirect_uri"))
                        || !expected.get().codeChallenge().equals(challenge)) {
                    exchange.sendResponseHeaders(400, -1);
                    return;
                }
                long now = System.currentTimeMillis();
                var claims = new JWTClaimsSet.Builder()
                        .issuer("https://login.microsoftonline.com/" + TENANT + "/v2.0")
                        .subject("fixture-subject").audience(CLIENT.toString()).issueTime(new Date(now))
                        .expirationTime(new Date(now + 600000))
                        .claim("nonce", "wrong-nonce".equals(scenario) ? "wrong" : expected.get().nonce())
                        .claim("tid", TENANT.toString())
                        .claim("oid", ("unbound".equals(scenario) ? UNBOUND_OBJECT : OBJECT).toString())
                        .claim("ver", "2.0");
                var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("fixture").build(),
                        claims.build());
                jwt.sign(new RSASSASigner(key));
                String json = switch (scenario) {
                    case "missing" -> "{}";
                    case "error" -> "{\"error\":\"invalid_grant\",\"id_token\":\"" + jwt.serialize() + "\"}";
                    case "duplicate" -> "{\"id_token\":\"" + jwt.serialize() + "\",\"id_token\":\""
                            + jwt.serialize() + "\"}";
                    case "oversized" -> "{\"padding\":\"" + "x".repeat(66000) + "\"}";
                    default -> "{\"id_token\":\"" + jwt.serialize() + "\",\"access_token\":\"fixture\"}";
                };
                byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, bytes.length);
                exchange.getResponseBody().write(bytes);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (Exception e) {
                if (!"slow-body".equals(scenario) && !"oversized".equals(scenario)) {
                    throw new IllegalStateException("Mock request failed", e);
                }
            }
        });
        server.createContext("/redirect-target", exchange -> {
            redirects.incrementAndGet();
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();
        try (var connection = DriverManager.getConnection(required("LAB_JDBC_URL"),
                required("LAB_DB_USER"), required("LAB_DB_PASSWORD"))) {
            URI endpoint = URI.create("https://127.0.0.1:" + server.getAddress().getPort() + "/token");
            HttpClient trusted = HttpClient.newBuilder().sslContext(clientContext)
                    .connectTimeout(Duration.ofSeconds(2)).build();
            var verifier = new EntraIdTokenVerifier(TENANT, CLIENT, new JWKSet(key.toPublicJWK()));
            var transactions = new OidcTransactionRepository();
            try (var client = new EntraAuthorizationCodeClient(TENANT, CLIENT, SECRET.toCharArray(),
                    endpoint, trusted, Duration.ofSeconds(3), verifier)) {
                var challenge = transactions.begin(connection, SESSION, TENANT, CLIENT, REDIRECT);
                expected.set(challenge);
                var transaction = transactions.consume(connection, SESSION, challenge.state());
                var identity = client.redeem("fixture-code", transaction);
                if (!OBJECT.equals(identity.objectId())) {
                    throw new AssertionError("Unexpected identity");
                }
                exerciseBoundPolicy(connection, identity);
                var coordinator = new EntraLoginCoordinator(
                        transactions, client, new IdentityBindingRepository());
                challenge = transactions.begin(connection, SESSION, TENANT, CLIENT, REDIRECT);
                expected.set(challenge);
                var callback = challenge;
                int requestsBeforeWrongSession = requests.get();
                expectFailure(() -> coordinator.complete(connection, "different-session",
                        callback.state(), "fixture-code"));
                if (requests.get() != requestsBeforeWrongSession) {
                    throw new AssertionError("Wrong session triggered a token request");
                }
                connection.setAutoCommit(false);
                try {
                    try {
                        coordinator.complete(connection, SESSION, callback.state(), "fixture-code");
                        throw new AssertionError("Expected auto-commit requirement");
                    } catch (java.sql.SQLException expectedFailure) {
                        connection.rollback();
                    }
                } finally {
                    connection.setAutoCommit(true);
                }
                if (requests.get() != requestsBeforeWrongSession) {
                    throw new AssertionError("Uncommitted callback triggered a token request");
                }
                var principal = coordinator.complete(connection, SESSION, callback.state(), "fixture-code");
                if (principal.identity().userId() != 10 || principal.clientId() != 40
                        || !OBJECT.equals(principal.identity().objectId())
                        || !principal.tokenExpiresAt().isAfter(java.time.Instant.now())
                        || principal.toString().contains(OBJECT.toString())) {
                    throw new AssertionError("Unexpected server-side principal");
                }
                expectFailure(() -> coordinator.complete(connection, SESSION, callback.state(), "fixture-code"));

                var attributes = new HashMap<String, Object>();
                HttpSession session = (HttpSession) java.lang.reflect.Proxy.newProxyInstance(
                        EntraAuthorizationCodeClientTest.class.getClassLoader(), new Class<?>[] {HttpSession.class},
                        (proxy, method, arguments) -> switch (method.getName()) {
                            case "getId" -> SESSION;
                            case "getAttribute" -> attributes.get((String) arguments[0]);
                            case "setAttribute" -> {
                                attributes.put((String) arguments[0], arguments[1]);
                                yield null;
                            }
                            case "removeAttribute" -> {
                                attributes.remove((String) arguments[0]);
                                yield null;
                            }
                            default -> throw new AssertionError("Unexpected session call");
                        });
                challenge = transactions.begin(connection, SESSION, TENANT, CLIENT, REDIRECT);
                expected.set(challenge);
                var webCallback = challenge;
                var webPrincipal = VerifiedWebIdentity.complete(session, connection, coordinator,
                        webCallback.state(), "fixture-code");
                if (VerifiedWebIdentity.get(session) != webPrincipal || webPrincipal.identity().userId() != 10) {
                    throw new AssertionError("Verified identity not retained in server-side session");
                }
                UUID systemGroup = UUID.fromString("00000000-0000-0000-0000-000000000004");
                UUID clientGroup = UUID.fromString("00000000-0000-0000-0000-000000000005");
                try (var sql = connection.createStatement()) {
                    sql.executeUpdate("UPDATE adempiere.ad_user_roles SET isactive='Y' WHERE ad_user_id=10");
                }
                var bindings = new IdentityBindingRepository();
                var roles = new BoundRoleRepository();
                var webGate = new AdministrativeAccessGate(webPrincipal.identity(), systemGroup, clientGroup,
                        20, 30, 40, (person, groups) -> Set.of(systemGroup),
                        (person, clientId) -> bindings.isCurrentBinding(connection, person, clientId),
                        (person, managed, role, roleClient) ->
                                roles.isAssigned(connection, person, managed, role, roleClient), System::nanoTime);
                var loginValidator = new BoundLoginValidator(() -> session, ignored -> webGate);
                var context = new java.util.Properties();
                ServerContext.setCurrentInstance(context);
                try {
                    Env.setContext(context, Env.AD_CLIENT_ID, 0);
                    if (loginValidator.login(0, 20, 10) != null
                            || loginValidator.login(0, 20, 11) == null) {
                        throw new AssertionError("Callback identity was not enforced at login");
                    }
                } finally {
                    ServerContext.dispose();
                }
                expectFailure(() -> VerifiedWebIdentity.complete(session, connection, coordinator,
                        webCallback.state(), "fixture-code"));
                if (VerifiedWebIdentity.get(session) != null) {
                    throw new AssertionError("Failed callback retained a previous session identity");
                }

                mode.set("unbound");
                challenge = transactions.begin(connection, SESSION, TENANT, CLIENT, REDIRECT);
                expected.set(challenge);
                var unbound = challenge;
                expectFailure(() -> coordinator.complete(connection, SESSION, unbound.state(), "fixture-code"));
                expectFailure(() -> coordinator.complete(connection, SESSION, unbound.state(), "fixture-code"));
                mode.set("valid");
                try (var sql = connection.createStatement()) {
                    sql.executeUpdate("UPDATE adempiere.x_entra_identity_binding SET is_active=false");
                }
                challenge = transactions.begin(connection, SESSION, TENANT, CLIENT, REDIRECT);
                expected.set(challenge);
                var inactive = challenge;
                expectFailure(() -> coordinator.complete(connection, SESSION, inactive.state(), "fixture-code"));
                int before = requests.get();
                expectFailure(() -> client.redeem("fixture-code", transaction));
                if (requests.get() != before) {
                    throw new AssertionError("Consumed transaction triggered another request");
                }
                challenge = transactions.begin(connection, SESSION, OBJECT, CLIENT, REDIRECT);
                var wrongTenant = transactions.consume(connection, SESSION, challenge.state());
                before = requests.get();
                expectFailure(() -> client.redeem("fixture-code", wrongTenant));
                if (requests.get() != before) {
                    throw new AssertionError("Wrong transaction triggered a request");
                }
                for (String invalid : new String[] {
                        "missing", "error", "duplicate", "oversized", "wrong-nonce", "status", "redirect"
                }) {
                    mode.set(invalid);
                    challenge = transactions.begin(connection, SESSION, TENANT, CLIENT, REDIRECT);
                    expected.set(challenge);
                    var current = transactions.consume(connection, SESSION, challenge.state());
                    expectFailure(() -> client.redeem("fixture-code", current));
                    expectFailure(() -> client.redeem("fixture-code", current));
                }
                if (redirects.get() != 0) {
                    throw new AssertionError("Redirect must not be followed");
                }
                mode.set("valid");
                challenge = transactions.begin(connection, SESSION, TENANT, CLIENT, REDIRECT);
                expected.set(challenge);
                var untrustedTransaction = transactions.consume(connection, SESSION, challenge.state());
                try (var untrusted = new EntraAuthorizationCodeClient(TENANT, CLIENT, SECRET.toCharArray(),
                        endpoint, HttpClient.newHttpClient(), Duration.ofSeconds(3), verifier)) {
                    expectFailure(() -> untrusted.redeem("fixture-code", untrustedTransaction));
                }
                mode.set("slow-body");
                challenge = transactions.begin(connection, SESSION, TENANT, CLIENT, REDIRECT);
                expected.set(challenge);
                var current = transactions.consume(connection, SESSION, challenge.state());
                try (var timed = new EntraAuthorizationCodeClient(TENANT, CLIENT, SECRET.toCharArray(),
                        endpoint, trusted, Duration.ofMillis(300), verifier)) {
                    long start = System.nanoTime();
                    expectFailure(() -> timed.redeem("fixture-code", current));
                    if (System.nanoTime() - start > Duration.ofMillis(1200).toNanos()) {
                        throw new AssertionError("Token body exceeded configured deadline");
                    }
                }
            }
            System.out.println("EntraAuthorizationCodeClient: all tests passed");
        } finally {
            server.stop(0);
            executor.shutdownNow();
        }
    }

    private static void exerciseBoundPolicy(Connection connection,
            EntraIdTokenVerifier.VerifiedIdentity verified) throws Exception {
        try (var sql = connection.createStatement()) {
            sql.executeUpdate("""
                    INSERT INTO adempiere.ad_client
                      (ad_client_id, ad_org_id, createdby, updatedby, value, name)
                    VALUES (0, 0, 0, 0, 'system', 'system'), (40, 0, 0, 0, 'client', 'client')
                    """);
            sql.executeUpdate("""
                    INSERT INTO adempiere.ad_user
                      (ad_user_id, ad_client_id, ad_org_id, createdby, updatedby, name)
                    VALUES (10, 40, 0, 0, 0, 'same-name'), (11, 40, 0, 0, 0, 'same-name')
                    """);
            sql.executeUpdate("""
                    INSERT INTO adempiere.ad_role (ad_role_id, ad_client_id, isaccessallorgs)
                    VALUES (20, 0, 'Y')
                    """);
            sql.executeUpdate("""
                    INSERT INTO adempiere.ad_user_roles (ad_user_id, ad_role_id, ad_client_id)
                    VALUES (10, 20, 0)
                    """);
            sql.executeUpdate("""
                    INSERT INTO adempiere.x_entra_identity_binding
                      (tenant_id, object_id, ad_user_id, managed_client_id)
                    VALUES ('00000000-0000-0000-0000-000000000001',
                            '00000000-0000-0000-0000-000000000003', 10, 40)
                    """);
            var bindings = new IdentityBindingRepository();
            var binding = bindings.findByVerifiedIdentity(connection, verified).orElseThrow();
            if (binding.identity().userId() != 10) {
                throw new AssertionError("Unexpected bound user");
            }
            UUID systemGroup = UUID.fromString("00000000-0000-0000-0000-000000000004");
            UUID clientGroup = UUID.fromString("00000000-0000-0000-0000-000000000005");
            var membership = new AtomicReference<>(Set.of(systemGroup));
            var clock = new java.util.concurrent.atomic.AtomicLong();
            var roles = new BoundRoleRepository();
            var gate = new AdministrativeAccessGate(binding.identity(), systemGroup, clientGroup,
                    20, 30, 40, (identity, groups) -> membership.get(),
                    (identity, client) -> bindings.isCurrentBinding(connection, identity, client),
                    (identity, managed, role, client) ->
                            roles.isAssigned(connection, identity, managed, role, client), clock::get);
            if (gate.authorize(binding.identity(), 20, 0) != AdministrativeAccessGate.Decision.ALLOW) {
                throw new AssertionError("Expected initial role access");
            }
            membership.set(Set.of());
            clock.set(Duration.ofMinutes(5).toNanos());
            if (gate.authorize(binding.identity(), 20, 0)
                    != AdministrativeAccessGate.Decision.NOT_A_MEMBER) {
                throw new AssertionError("Expected group removal to deny the policy");
            }
            sql.executeUpdate("UPDATE adempiere.ad_user_roles SET isactive='N' WHERE ad_user_id=10");
            if (gate.authorize(binding.identity(), 20, 0)
                    != AdministrativeAccessGate.Decision.ROLE_NOT_ASSIGNED) {
                throw new AssertionError("Expected inactive role assignment to be denied");
            }
        }
    }

    private static Map<String, String> parseForm(String form) {
        Map<String, String> values = new HashMap<>();
        for (String pair : form.split("&")) {
            String[] parts = pair.split("=", 2);
            if (parts.length != 2 || values.putIfAbsent(
                    URLDecoder.decode(parts[0], StandardCharsets.UTF_8),
                    URLDecoder.decode(parts[1], StandardCharsets.UTF_8)) != null) {
                throw new IllegalArgumentException("Invalid form");
            }
        }
        return values;
    }

    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException(name + " is required for the isolated test");
        }
        return value;
    }

    private static void expectFailure(Checked action) throws Exception {
        try {
            action.run();
        } catch (IOException | SecurityException expected) {
            return;
        }
        throw new AssertionError("Expected token exchange to fail");
    }

    @FunctionalInterface
    private interface Checked {
        void run() throws Exception;
    }
}
