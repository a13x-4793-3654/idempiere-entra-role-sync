package org.idempiere.entrasync;

import java.io.IOException;
import java.io.StringReader;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;

/**
 * Experimental single-tenant confidential-client code exchange. The secret
 * must come from protected configuration, not from an HTTP request.
 */
public final class EntraAuthorizationCodeClient implements AutoCloseable {
    private static final int MAX_BYTES = 65536;
    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private final UUID tenantId;
    private final UUID clientId;
    private final char[] secret;
    private final URI endpoint;
    private final HttpClient http;
    private final Duration timeout;
    private final EntraIdTokenVerifier verifier;
    private boolean closed;

    public EntraAuthorizationCodeClient(UUID tenantId, UUID clientId, char[] secret) {
        this(tenantId, clientId, secret, tokenEndpoint(tenantId),
                HttpClient.newBuilder().connectTimeout(TIMEOUT)
                        .followRedirects(HttpClient.Redirect.NEVER).build(),
                TIMEOUT, new EntraIdTokenVerifier(tenantId, clientId));
    }

    EntraAuthorizationCodeClient(UUID tenantId, UUID clientId, char[] secret, URI endpoint,
            HttpClient http, Duration timeout, EntraIdTokenVerifier verifier) {
        this.tenantId = requireId(tenantId);
        this.clientId = requireId(clientId);
        Objects.requireNonNull(secret, "secret");
        this.endpoint = Objects.requireNonNull(endpoint, "endpoint");
        this.http = Objects.requireNonNull(http, "http");
        this.timeout = Objects.requireNonNull(timeout, "timeout");
        this.verifier = Objects.requireNonNull(verifier, "verifier");
        if (secret.length == 0 || secret.length > 4096 || timeout.isNegative() || timeout.isZero()
                || http.followRedirects() != HttpClient.Redirect.NEVER
                || !"https".equalsIgnoreCase(endpoint.getScheme()) || endpoint.getUserInfo() != null
                || endpoint.getFragment() != null || endpoint.getQuery() != null
                || (!tokenEndpoint(tenantId).equals(endpoint)
                    && !"127.0.0.1".equals(endpoint.getHost()))) {
            throw new IllegalArgumentException("Invalid Entra token client configuration");
        }
        this.secret = secret.clone();
    }

    public synchronized EntraIdTokenVerifier.VerifiedIdentity redeem(
            String code, OidcTransactionRepository.ConsumedTransaction transaction)
            throws IOException, InterruptedException {
        if (closed) {
            throw new IllegalStateException("Token client closed");
        }
        Objects.requireNonNull(transaction, "transaction");
        if (code == null || code.isEmpty() || code.length() > 8192
                || !code.chars().allMatch(c -> c >= 33 && c <= 126)) {
            throw new SecurityException("Invalid authorization code");
        }
        String codeVerifier = transaction.consumeCodeVerifier(tenantId, clientId);
        String body = "client_id=" + encode(clientId.toString())
                + "&client_secret=" + encode(new String(secret))
                + "&grant_type=authorization_code"
                + "&code=" + encode(code)
                + "&redirect_uri=" + encode(transaction.redirectUri().toASCIIString())
                + "&code_verifier=" + encode(codeVerifier);
        HttpRequest request = HttpRequest.newBuilder(endpoint).timeout(timeout)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8)).build();
        var pending = http.sendAsync(request, info -> new BoundedBodySubscriber(MAX_BYTES));
        HttpResponse<byte[]> response;
        try {
            response = pending.get(timeout.toNanos(), TimeUnit.NANOSECONDS);
        } catch (InterruptedException e) {
            pending.cancel(true);
            throw e;
        } catch (TimeoutException e) {
            pending.cancel(true);
            throw new IOException("Entra token exchange timed out");
        } catch (ExecutionException e) {
            throw new IOException("Entra token exchange failed");
        }
        if (response.statusCode() != 200) {
            throw new IOException("Entra token exchange returned HTTP " + response.statusCode());
        }
        String json;
        try {
            json = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(response.body())).toString();
        } catch (CharacterCodingException e) {
            throw new IOException("Invalid token response encoding");
        }
        return verifier.verify(readIdToken(json), transaction);
    }

    private static String readIdToken(String json) throws IOException {
        String idToken = null;
        Set<String> names = new HashSet<>();
        try (JsonReader reader = new JsonReader(new StringReader(json))) {
            reader.setLenient(false);
            reader.beginObject();
            while (reader.hasNext()) {
                String name = reader.nextName();
                if (!names.add(name) || "error".equals(name)) {
                    throw new IOException("Invalid token response");
                }
                if ("id_token".equals(name)) {
                    if (reader.peek() != JsonToken.STRING) {
                        throw new IOException("Invalid token response");
                    }
                    idToken = reader.nextString();
                } else {
                    reader.skipValue();
                }
            }
            reader.endObject();
            if (reader.peek() != JsonToken.END_DOCUMENT || idToken == null
                    || idToken.isEmpty() || idToken.length() > 16384) {
                throw new IOException("Invalid token response");
            }
            return idToken;
        } catch (IllegalStateException e) {
            throw new IOException("Invalid token response");
        }
    }

    private static URI tokenEndpoint(UUID tenantId) {
        return URI.create("https://login.microsoftonline.com/" + requireId(tenantId)
                + "/oauth2/v2.0/token");
    }

    private static UUID requireId(UUID id) {
        Objects.requireNonNull(id, "id");
        if (id.getMostSignificantBits() == 0 && id.getLeastSignificantBits() == 0) {
            throw new IllegalArgumentException("Nil ID");
        }
        return id;
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    @Override
    public synchronized void close() {
        Arrays.fill(secret, '\0');
        closed = true;
    }
}
