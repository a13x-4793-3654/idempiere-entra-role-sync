package org.idempiere.entrasync;

import java.io.IOException;
import java.io.StringReader;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;

/**
 * Experimental Graph client; the token provider must use an authenticated,
 * tenant-specific application credential with appropriate Graph permissions,
 * and must enforce its own bounded timeout.
 */
public final class GraphMembershipSource implements AdministrativeAccessGate.MembershipSource {
    private static final URI GRAPH = URI.create("https://graph.microsoft.com/v1.0/");
    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private static final int MAX_RESPONSE_BYTES = 32768;

    @FunctionalInterface
    public interface TokenProvider {
        String acquire(UUID tenantId) throws Exception;
    }

    private final UUID tenantId;
    private final TokenProvider tokens;
    private final URI base;
    private final HttpClient client;
    private final Duration timeout;

    public GraphMembershipSource(UUID tenantId, TokenProvider tokens) {
        this(tenantId, tokens, GRAPH,
                HttpClient.newBuilder().connectTimeout(TIMEOUT)
                        .followRedirects(HttpClient.Redirect.NEVER).build(),
                TIMEOUT);
    }

    GraphMembershipSource(UUID tenantId, TokenProvider tokens, URI base, HttpClient client, Duration timeout) {
        this.tenantId = Objects.requireNonNull(tenantId, "tenantId");
        this.tokens = Objects.requireNonNull(tokens, "tokens");
        this.base = Objects.requireNonNull(base, "base");
        this.client = Objects.requireNonNull(client, "client");
        this.timeout = Objects.requireNonNull(timeout, "timeout");
        if (isNil(tenantId) || timeout.isZero() || timeout.isNegative()
                || client.followRedirects() != HttpClient.Redirect.NEVER
                || !"https".equalsIgnoreCase(base.getScheme())
                || base.getUserInfo() != null || base.getQuery() != null || base.getFragment() != null
                || !"/v1.0/".equals(base.getPath())
                || (!GRAPH.equals(base) && !"127.0.0.1".equals(base.getHost()))) {
            throw new IllegalArgumentException("Invalid Graph client configuration");
        }
    }

    @Override
    public Set<UUID> check(AdministrativeAccessGate.Identity identity, Set<UUID> groupIds)
            throws IOException, InterruptedException {
        Objects.requireNonNull(identity, "identity");
        Objects.requireNonNull(groupIds, "groupIds");
        if (!tenantId.equals(identity.tenantId()) || groupIds.size() != 2
                || groupIds.stream().anyMatch(id -> id == null || isNil(id))) {
            throw new IOException("Invalid Graph membership request");
        }
        Set<UUID> requested = Set.copyOf(groupIds);
        if (requested.size() != 2) {
            throw new IOException("Invalid Graph membership request");
        }
        String token;
        try {
            token = tokens.acquire(tenantId);
        } catch (InterruptedException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("Graph credential unavailable");
        }
        if (token == null || token.length() > 8192
                || !token.matches("[A-Za-z0-9._~+/-]+=*")) {
            throw new IOException("Graph credential unavailable");
        }

        List<UUID> ordered = new ArrayList<>(requested);
        ordered.sort(UUID::compareTo);
        for (UUID group : ordered) {
            String metadata = send(HttpRequest.newBuilder(base.resolve(
                    "groups/" + group + "?$select=id,securityEnabled,visibility,groupTypes"))
                    .timeout(timeout).header("Authorization", "Bearer " + token).GET().build());
            validateGroup(metadata, group);
        }
        String body = "{\"groupIds\":[\"" + ordered.get(0) + "\",\"" + ordered.get(1) + "\"]}";
        String response = send(HttpRequest.newBuilder(base.resolve(
                "users/" + identity.objectId() + "/checkMemberGroups"))
                .timeout(timeout).header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8)).build());
        Set<UUID> memberships = parseMembership(response, requested);
        String account = send(HttpRequest.newBuilder(base.resolve(
                "users/" + identity.objectId() + "?$select=id,accountEnabled"))
                .timeout(timeout).header("Authorization", "Bearer " + token).GET().build());
        validateEnabledUser(account, identity.objectId());
        return memberships;
    }

    private static void validateEnabledUser(String json, UUID expected) throws IOException {
        boolean idSeen = false;
        boolean enabled = false;
        Set<String> names = new HashSet<>();
        try (JsonReader reader = reader(json)) {
            reader.beginObject();
            while (reader.hasNext()) {
                String name = reader.nextName();
                if (!names.add(name)) {
                    throw new IOException("Invalid Graph user response");
                }
                switch (name) {
                    case "id":
                        idSeen = expected.equals(readId(reader));
                        break;
                    case "accountEnabled":
                        if (reader.peek() != JsonToken.BOOLEAN) {
                            throw new IOException("Invalid Graph user response");
                        }
                        enabled = reader.nextBoolean();
                        break;
                    default:
                        reader.skipValue();
                }
            }
            reader.endObject();
            if (reader.peek() != JsonToken.END_DOCUMENT || !idSeen || !enabled) {
                throw new IOException("Graph account unavailable or disabled");
            }
        } catch (IllegalStateException | NumberFormatException e) {
            throw new IOException("Invalid Graph user response");
        }
    }

    private String send(HttpRequest request) throws IOException, InterruptedException {
        HttpResponse<byte[]> response;
        CompletableFuture<HttpResponse<byte[]>> pending =
                client.sendAsync(request, info -> new LimitedSubscriber());
        try {
            response = pending.get(timeout.toNanos(), TimeUnit.NANOSECONDS);
        } catch (TimeoutException e) {
            pending.cancel(true);
            throw new IOException("Graph request timed out");
        } catch (InterruptedException e) {
            pending.cancel(true);
            throw e;
        } catch (ExecutionException e) {
            throw new IOException("Graph request failed");
        }
        if (response.statusCode() != 200) {
            throw new IOException("Graph request returned HTTP " + response.statusCode());
        }
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(response.body())).toString();
        } catch (CharacterCodingException e) {
            throw new IOException("Invalid Graph response encoding");
        }
    }

    private static void validateGroup(String json, UUID expected) throws IOException {
        boolean idSeen = false;
        boolean securitySeen = false;
        boolean visibilitySeen = false;
        boolean typesSeen = false;
        Set<String> names = new HashSet<>();
        try (JsonReader reader = reader(json)) {
            reader.beginObject();
            while (reader.hasNext()) {
                String name = reader.nextName();
                if (!names.add(name)) {
                    throw new IOException("Invalid Graph group response");
                }
                switch (name) {
                    case "id":
                        idSeen = expected.equals(readId(reader));
                        break;
                    case "securityEnabled":
                        securitySeen = reader.peek() == JsonToken.BOOLEAN && reader.nextBoolean();
                        break;
                    case "visibility":
                        visibilitySeen = validVisibility(reader);
                        break;
                    case "groupTypes":
                        reader.beginArray();
                        typesSeen = !reader.hasNext();
                        reader.endArray();
                        break;
                    default:
                        reader.skipValue();
                }
            }
            reader.endObject();
            if (reader.peek() != JsonToken.END_DOCUMENT || !idSeen || !securitySeen
                    || !visibilitySeen || !typesSeen) {
                throw new IOException("Unsupported Graph security group");
            }
        } catch (IllegalStateException | NumberFormatException e) {
            throw new IOException("Invalid Graph group response");
        }
    }

    private static boolean validVisibility(JsonReader reader) throws IOException {
        if (reader.peek() == JsonToken.NULL) {
            reader.nextNull();
            return true;
        }
        if (reader.peek() != JsonToken.STRING) {
            return false;
        }
        String value = reader.nextString();
        return "Private".equalsIgnoreCase(value) || "Public".equalsIgnoreCase(value);
    }

    private static Set<UUID> parseMembership(String json, Set<UUID> requested) throws IOException {
        Set<String> names = new HashSet<>();
        Set<UUID> result = new HashSet<>();
        boolean valueSeen = false;
        try (JsonReader reader = reader(json)) {
            reader.beginObject();
            while (reader.hasNext()) {
                String name = reader.nextName();
                if (!names.add(name)) {
                    throw new IOException("Invalid Graph membership response");
                }
                if ("value".equals(name)) {
                    valueSeen = true;
                    reader.beginArray();
                    while (reader.hasNext()) {
                        UUID member = readId(reader);
                        if (!requested.contains(member) || !result.add(member)) {
                            throw new IOException("Invalid Graph membership response");
                        }
                    }
                    reader.endArray();
                } else {
                    reader.skipValue();
                }
            }
            reader.endObject();
            if (!valueSeen || reader.peek() != JsonToken.END_DOCUMENT) {
                throw new IOException("Invalid Graph membership response");
            }
        } catch (IllegalStateException | NumberFormatException e) {
            throw new IOException("Invalid Graph membership response");
        }
        return Set.copyOf(result);
    }

    private static JsonReader reader(String json) {
        JsonReader reader = new JsonReader(new StringReader(json));
        reader.setLenient(false);
        return reader;
    }

    private static UUID readId(JsonReader reader) throws IOException {
        if (reader.peek() != JsonToken.STRING) {
            throw new IOException("Invalid Graph object ID");
        }
        String text = reader.nextString();
        try {
            UUID id = UUID.fromString(text);
            if (!id.toString().equalsIgnoreCase(text) || isNil(id)) {
                throw new IllegalArgumentException();
            }
            return id;
        } catch (IllegalArgumentException e) {
            throw new IOException("Invalid Graph object ID");
        }
    }

    private static boolean isNil(UUID id) {
        return id.getMostSignificantBits() == 0 && id.getLeastSignificantBits() == 0;
    }

    private static final class LimitedSubscriber implements HttpResponse.BodySubscriber<byte[]> {
        private final HttpResponse.BodySubscriber<byte[]> delegate = HttpResponse.BodySubscribers.ofByteArray();
        private Flow.Subscription subscription;
        private int size;

        @Override
        public CompletionStage<byte[]> getBody() {
            return delegate.getBody();
        }

        @Override
        public void onSubscribe(Flow.Subscription value) {
            subscription = value;
            delegate.onSubscribe(value);
        }

        @Override
        public void onNext(List<ByteBuffer> buffers) {
            for (ByteBuffer buffer : buffers) {
                if (buffer.remaining() > MAX_RESPONSE_BYTES - size) {
                    subscription.cancel();
                    delegate.onError(new IOException("Graph response too large"));
                    return;
                }
                size += buffer.remaining();
            }
            delegate.onNext(buffers);
        }

        @Override
        public void onError(Throwable error) {
            delegate.onError(error);
        }

        @Override
        public void onComplete() {
            delegate.onComplete();
        }
    }
}
