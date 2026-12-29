package org.idempiere.entrasync;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import com.nimbusds.jose.util.Resource;
import com.nimbusds.jose.util.ResourceRetriever;

/** Retrieves only the configured HTTPS JWKS, without redirects or unbounded reads. */
final class JwksResourceRetriever implements ResourceRetriever {
    private static final int MAX_BYTES = 65536;
    private final URI endpoint;
    private final HttpClient client;
    private final Duration timeout;

    JwksResourceRetriever(URI endpoint) {
        this(endpoint, HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER).build(), Duration.ofSeconds(5));
    }

    JwksResourceRetriever(URI endpoint, HttpClient client, Duration timeout) {
        this.endpoint = Objects.requireNonNull(endpoint, "endpoint");
        this.client = Objects.requireNonNull(client, "client");
        this.timeout = Objects.requireNonNull(timeout, "timeout");
        if (!"https".equalsIgnoreCase(endpoint.getScheme()) || endpoint.getHost() == null
                || endpoint.getUserInfo() != null || endpoint.getFragment() != null
                || client.followRedirects() != HttpClient.Redirect.NEVER
                || timeout.isZero() || timeout.isNegative()) {
            throw new IllegalArgumentException("Invalid JWKS retrieval configuration");
        }
    }

    @Override
    public Resource retrieveResource(URL url) throws IOException {
        try {
            if (url == null || !endpoint.equals(url.toURI())) {
                throw new IOException("Unexpected JWKS endpoint");
            }
        } catch (URISyntaxException e) {
            throw new IOException("Invalid JWKS endpoint");
        }
        var request = HttpRequest.newBuilder(endpoint).timeout(timeout).GET().build();
        var pending = client.sendAsync(request, info -> new BoundedBodySubscriber(MAX_BYTES));
        HttpResponse<byte[]> response;
        try {
            response = pending.get(timeout.toNanos(), TimeUnit.NANOSECONDS);
        } catch (InterruptedException e) {
            pending.cancel(true);
            Thread.currentThread().interrupt();
            throw new IOException("JWKS retrieval interrupted");
        } catch (TimeoutException e) {
            pending.cancel(true);
            throw new IOException("JWKS retrieval timed out");
        } catch (ExecutionException e) {
            throw new IOException("JWKS retrieval failed");
        }
        if (response.statusCode() != 200) {
            throw new IOException("JWKS endpoint returned HTTP " + response.statusCode());
        }
        try {
            String content = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(response.body())).toString();
            return new Resource(content, response.headers().firstValue("Content-Type").orElse(null));
        } catch (CharacterCodingException e) {
            throw new IOException("Invalid JWKS response encoding");
        }
    }
}
