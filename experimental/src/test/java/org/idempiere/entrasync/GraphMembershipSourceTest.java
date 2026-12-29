package org.idempiere.entrasync;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

public final class GraphMembershipSourceTest {
    private static final UUID TENANT = UUID.fromString("00000000-0000-0000-0000-000000000001");
    private static final UUID USER = UUID.fromString("00000000-0000-0000-0000-000000000002");
    private static final UUID SYSTEM_GROUP = UUID.fromString("00000000-0000-0000-0000-000000000003");
    private static final UUID CLIENT_GROUP = UUID.fromString("00000000-0000-0000-0000-000000000004");
    private static final UUID OTHER = UUID.fromString("00000000-0000-0000-0000-000000000005");
    private static final Set<UUID> GROUPS = Set.of(SYSTEM_GROUP, CLIENT_GROUP);
    private static final AdministrativeAccessGate.Identity IDENTITY =
            new AdministrativeAccessGate.Identity(TENANT, USER, 10);

    public static void main(String[] args) throws Exception {
        String path = required("LAB_KEYSTORE");
        char[] password = required("LAB_KEYSTORE_PASSWORD").toCharArray();
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (var input = Files.newInputStream(Path.of(path))) {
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
        HttpsServer server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(serverContext));
        server.setExecutor(executor);
        AtomicReference<String> mode = new AtomicReference<>("valid");
        AtomicReference<String> membership = new AtomicReference<>("{\"value\":[]}");
        AtomicReference<String> account = new AtomicReference<>(
                "{\"id\":\"" + USER + "\",\"accountEnabled\":true}");
        AtomicInteger requests = new AtomicInteger();
        server.createContext("/v1.0/", exchange -> {
            String scenario = mode.get();
            try (exchange) {
                requests.incrementAndGet();
                if (!"Bearer mock-token".equals(exchange.getRequestHeaders().getFirst("Authorization"))) {
                    reply(exchange, 401, "{}");
                    return;
                }
                if ("status".equals(scenario)) {
                    reply(exchange, 403, "{}");
                    return;
                }
                if ("redirect".equals(scenario)) {
                    exchange.getResponseHeaders().add("Location", "https://example.invalid/");
                    reply(exchange, 302, "{}");
                    return;
                }
                if ("delay".equals(scenario)) {
                    try {
                        Thread.sleep(1500);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
                if ("slow-body".equals(scenario)) {
                    exchange.sendResponseHeaders(200, 2);
                    exchange.getResponseBody().write('{');
                    exchange.getResponseBody().flush();
                    try {
                        Thread.sleep(1500);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                    exchange.getResponseBody().write('}');
                    return;
                }
                String requestPath = exchange.getRequestURI().getPath();
                if (requestPath.startsWith("/v1.0/groups/") && "GET".equals(exchange.getRequestMethod())) {
                    String group = requestPath.substring("/v1.0/groups/".length());
                    String security = "bad-security".equals(scenario) ? "false" : "true";
                    String visibility = "hidden".equals(scenario) ? "\"HiddenMembership\"" : "null";
                    String types = "dynamic".equals(scenario) ? "[\"DynamicMembership\"]" : "[]";
                    String extra = "duplicate-metadata".equals(scenario) ? ",\"id\":\"" + group + "\"" : "";
                    String id = "wrong-group".equals(scenario) ? OTHER.toString() : group;
                    reply(exchange, 200, "{\"id\":\"" + id + "\",\"securityEnabled\":" + security
                            + ",\"visibility\":" + visibility + ",\"groupTypes\":" + types + extra + "}");
                } else if (requestPath.equals("/v1.0/users/" + USER + "/checkMemberGroups")
                        && "POST".equals(exchange.getRequestMethod())) {
                    String requestBody = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                    if (!requestBody.contains(SYSTEM_GROUP.toString())
                            || !requestBody.contains(CLIENT_GROUP.toString())) {
                        reply(exchange, 400, "{}");
                    } else {
                        reply(exchange, 200, membership.get());
                    }
                } else if (requestPath.equals("/v1.0/users/" + USER)
                        && "GET".equals(exchange.getRequestMethod())
                        && "$select=id,accountEnabled".equals(exchange.getRequestURI().getQuery())) {
                    reply(exchange, 200, account.get());
                } else {
                    reply(exchange, 404, "{}");
                }
            } catch (IOException e) {
                if (!"delay".equals(scenario) && !"slow-body".equals(scenario)) {
                    throw new IllegalStateException("Mock request failed", e);
                }
            }
        });
        server.start();
        try {
            URI base = URI.create("https://127.0.0.1:" + server.getAddress().getPort() + "/v1.0/");
            HttpClient trusted = HttpClient.newBuilder().sslContext(clientContext)
                    .connectTimeout(Duration.ofSeconds(2)).build();
            var source = new GraphMembershipSource(TENANT, tenant -> {
                equal(tenant, TENANT);
                return "mock-token";
            }, base, trusted, Duration.ofSeconds(3));

            equal(source.check(IDENTITY, GROUPS), Set.of());
            membership.set("{\"value\":[\"" + SYSTEM_GROUP + "\"]}");
            equal(source.check(IDENTITY, GROUPS), Set.of(SYSTEM_GROUP));
            membership.set("{\"value\":[\"" + CLIENT_GROUP + "\",\"" + SYSTEM_GROUP + "\"]}");
            equal(source.check(IDENTITY, GROUPS), GROUPS);
            AtomicReference<Long> clock = new AtomicReference<>(0L);
            var gate = new AdministrativeAccessGate(IDENTITY, SYSTEM_GROUP, CLIENT_GROUP,
                    20, 30, 40, source, (identity, client) -> true,
                    (identity, managed, role, client) -> true, clock::get);
            equal(gate.authorize(IDENTITY, 20, 0), AdministrativeAccessGate.Decision.ALLOW);
            membership.set("{\"value\":[\"" + CLIENT_GROUP + "\"]}");
            clock.set(Duration.ofMinutes(5).toNanos());
            equal(gate.authorize(IDENTITY, 20, 0), AdministrativeAccessGate.Decision.NOT_A_MEMBER);
            equal(gate.authorize(IDENTITY, 30, 40), AdministrativeAccessGate.Decision.ALLOW);
            mode.set("status");
            clock.set(Duration.ofMinutes(10).toNanos());
            equal(gate.authorize(IDENTITY, 20, 0),
                    AdministrativeAccessGate.Decision.MEMBERSHIP_UNAVAILABLE);
            mode.set("valid");

            membership.set("{\"value\":[\"" + SYSTEM_GROUP + "\"]}");
            account.set("{\"id\":\"" + USER + "\",\"accountEnabled\":false}");
            clock.set(Duration.ofMinutes(15).toNanos());
            equal(gate.authorize(IDENTITY, 20, 0),
                    AdministrativeAccessGate.Decision.MEMBERSHIP_UNAVAILABLE);
            for (String invalid : new String[] {
                    "{}", "{\"id\":\"" + USER + "\"}",
                    "{\"id\":\"" + USER + "\",\"accountEnabled\":null}",
                    "{\"id\":\"" + USER + "\",\"accountEnabled\":\"true\"}",
                    "{\"id\":\"" + OTHER + "\",\"accountEnabled\":true}",
                    "{\"id\":\"" + USER + "\",\"accountEnabled\":true,\"accountEnabled\":true}",
                    "{\"id\":\"" + USER + "\",\"accountEnabled\":true} trailing"
            }) {
                account.set(invalid);
                expectFailure(() -> source.check(IDENTITY, GROUPS));
            }
            account.set("{\"id\":\"" + USER + "\",\"accountEnabled\":true}");

            int before = requests.get();
            expectFailure(() -> source.check(new AdministrativeAccessGate.Identity(OTHER, USER, 10), GROUPS));
            expectFailure(() -> source.check(IDENTITY, Set.of(SYSTEM_GROUP)));
            equal(requests.get(), before);

            for (String invalid : new String[] {
                    "{}", "{\"value\":null}", "{\"value\":[\"" + OTHER + "\"]}",
                    "{\"value\":[\"" + SYSTEM_GROUP + "\",\"" + SYSTEM_GROUP + "\"]}",
                    "{\"value\":[],\"value\":[]}", "{\"value\":[]} trailing",
                    "{\"value\":[\"1-2-3-4-5\"]}", "{\"value\":[1]}",
                    "{\"value\":[],\"padding\":\"" + "x".repeat(33000) + "\"}"
            }) {
                membership.set(invalid);
                expectFailure(() -> source.check(IDENTITY, GROUPS));
            }
            membership.set("{\"value\":[]}");
            for (String invalid : new String[] {
                    "bad-security", "hidden", "dynamic", "duplicate-metadata", "wrong-group",
                    "status", "redirect"
            }) {
                mode.set(invalid);
                expectFailure(() -> source.check(IDENTITY, GROUPS));
            }
            mode.set("valid");
            var invalidToken = new GraphMembershipSource(TENANT, tenant -> "mock\r\nheader",
                    base, trusted, Duration.ofSeconds(3));
            before = requests.get();
            expectFailure(() -> invalidToken.check(IDENTITY, GROUPS));
            equal(requests.get(), before);
            var untrusted = new GraphMembershipSource(TENANT, tenant -> "mock-token",
                    base, HttpClient.newHttpClient(), Duration.ofSeconds(3));
            expectFailure(() -> untrusted.check(IDENTITY, GROUPS));
            mode.set("delay");
            var timed = new GraphMembershipSource(TENANT, tenant -> "mock-token",
                    base, trusted, Duration.ofMillis(300));
            expectFailure(() -> timed.check(IDENTITY, GROUPS));
            mode.set("slow-body");
            long start = System.nanoTime();
            expectFailure(() -> timed.check(IDENTITY, GROUPS));
            if (System.nanoTime() - start > Duration.ofMillis(1200).toNanos()) {
                throw new AssertionError("Response body exceeded the configured deadline");
            }
            System.out.println("GraphMembershipSource: all tests passed");
        } finally {
            server.stop(0);
            executor.shutdownNow();
        }
    }

    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException(name + " is required for the isolated test");
        }
        return value;
    }

    private static void reply(com.sun.net.httpserver.HttpExchange exchange, int status, String value)
            throws IOException {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
    }

    private static void expectFailure(Checked action) throws Exception {
        try {
            action.run();
        } catch (IOException expected) {
            return;
        }
        throw new AssertionError("Expected the Graph request to fail closed");
    }

    private static void equal(Object actual, Object expected) {
        if (!expected.equals(actual)) {
            throw new AssertionError("Expected " + expected + ", got " + actual);
        }
    }

    @FunctionalInterface
    private interface Checked {
        void run() throws Exception;
    }
}
