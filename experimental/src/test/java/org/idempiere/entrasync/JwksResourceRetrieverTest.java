package org.idempiere.entrasync;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.openid.connect.sdk.Nonce;
import com.nimbusds.openid.connect.sdk.validators.IDTokenValidator;

public final class JwksResourceRetrieverTest {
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
        var server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(serverContext));
        server.setExecutor(executor);
        AtomicReference<String> mode = new AtomicReference<>("valid");
        AtomicInteger followed = new AtomicInteger();
        var signingKey = new RSAKeyGenerator(2048).keyID("fixture").generate();
        String keysJson = new JWKSet(signingKey.toPublicJWK()).toString();
        server.createContext("/keys", exchange -> {
            String scenario = mode.get();
            try (exchange) {
                if ("redirect".equals(scenario)) {
                    exchange.getResponseHeaders().set("Location", "/follow");
                    exchange.sendResponseHeaders(302, -1);
                } else if ("status".equals(scenario)) {
                    exchange.sendResponseHeaders(403, -1);
                } else if ("slow-body".equals(scenario)) {
                    exchange.sendResponseHeaders(200, 2);
                    exchange.getResponseBody().write('{');
                    exchange.getResponseBody().flush();
                    Thread.sleep(1500);
                    exchange.getResponseBody().write('}');
                } else {
                    byte[] data = switch (scenario) {
                        case "oversized" -> new byte[65537];
                        case "encoding" -> new byte[] {(byte) 0xff};
                        case "signed-keys" -> keysJson.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                        default -> "{\"keys\":[]}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
                    };
                    exchange.getResponseHeaders().set("Content-Type", "application/json");
                    exchange.sendResponseHeaders(200, data.length);
                    exchange.getResponseBody().write(data);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (IOException e) {
                if (!"slow-body".equals(scenario) && !"oversized".equals(scenario)) {
                    throw new IllegalStateException("Mock request failed", e);
                }
            }
        });
        server.createContext("/follow", exchange -> {
            followed.incrementAndGet();
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();
        try {
            URI endpoint = URI.create("https://127.0.0.1:" + server.getAddress().getPort() + "/keys");
            HttpClient trusted = HttpClient.newBuilder().sslContext(clientContext)
                    .connectTimeout(Duration.ofSeconds(2)).build();
            var retriever = new JwksResourceRetriever(endpoint, trusted, Duration.ofSeconds(3));
            if (!"{\"keys\":[]}".equals(retriever.retrieveResource(endpoint.toURL()).getContent())) {
                throw new AssertionError("Unexpected JWKS body");
            }
            mode.set("signed-keys");
            long now = System.currentTimeMillis();
            var claims = new JWTClaimsSet.Builder().issuer("https://issuer.invalid")
                    .subject("fixture").audience("fixture-client")
                    .issueTime(new java.util.Date(now)).expirationTime(new java.util.Date(now + 600000))
                    .claim("nonce", "fixture-nonce").build();
            var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("fixture").build(),
                    claims);
            jwt.sign(new RSASSASigner(signingKey));
            var validator = new IDTokenValidator(new Issuer("https://issuer.invalid"),
                    new ClientID("fixture-client"), JWSAlgorithm.RS256, endpoint.toURL(), retriever);
            validator.validate(jwt, new Nonce("fixture-nonce"));
            expectFailure(() -> retriever.retrieveResource(endpoint.resolve("/other").toURL()));
            for (String invalid : new String[] {"redirect", "status", "oversized", "encoding"}) {
                mode.set(invalid);
                expectFailure(() -> retriever.retrieveResource(endpoint.toURL()));
            }
            if (followed.get() != 0) {
                throw new AssertionError("Redirect must not be followed");
            }
            mode.set("valid");
            var untrusted = new JwksResourceRetriever(endpoint, HttpClient.newHttpClient(),
                    Duration.ofSeconds(3));
            expectFailure(() -> untrusted.retrieveResource(endpoint.toURL()));
            mode.set("slow-body");
            var timed = new JwksResourceRetriever(endpoint, trusted, Duration.ofMillis(300));
            long start = System.nanoTime();
            expectFailure(() -> timed.retrieveResource(endpoint.toURL()));
            if (System.nanoTime() - start > Duration.ofMillis(1200).toNanos()) {
                throw new AssertionError("JWKS body exceeded the configured deadline");
            }
            System.out.println("JwksResourceRetriever: all tests passed");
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

    private static void expectFailure(Checked action) throws Exception {
        try {
            action.run();
        } catch (IOException expected) {
            return;
        }
        throw new AssertionError("Expected JWKS retrieval to fail");
    }

    @FunctionalInterface
    private interface Checked {
        void run() throws Exception;
    }
}
