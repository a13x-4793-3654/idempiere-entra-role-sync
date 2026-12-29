package org.idempiere.entrasync;

import java.net.MalformedURLException;
import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.openid.connect.sdk.Nonce;
import com.nimbusds.openid.connect.sdk.claims.IDTokenClaimsSet;
import com.nimbusds.openid.connect.sdk.validators.IDTokenValidator;

/**
 * Experimental single-tenant Entra v2 ID-token verification. This does not
 * initiate OIDC, consume callback state, or bind the result to an iDempiere user.
 */
public final class EntraIdTokenVerifier {
    private static final int MAX_TOKEN_LENGTH = 16384;
    private final UUID tenantId;
    private final String clientId;
    private final IDTokenValidator validator;

    public EntraIdTokenVerifier(UUID tenantId, UUID clientId) {
        this(tenantId, clientId, null);
    }

    EntraIdTokenVerifier(UUID tenantId, UUID clientId, JWKSet testKeys) {
        this.tenantId = requireId(tenantId);
        this.clientId = requireId(clientId).toString();
        String base = "https://login.microsoftonline.com/" + tenantId;
        var issuer = new Issuer(base + "/v2.0");
        var client = new ClientID(this.clientId);
        if (testKeys != null) {
            validator = new IDTokenValidator(issuer, client, JWSAlgorithm.RS256, testKeys);
        } else {
            try {
                URI jwks = URI.create(base + "/discovery/v2.0/keys");
                validator = new IDTokenValidator(issuer, client, JWSAlgorithm.RS256,
                        jwks.toURL(), new JwksResourceRetriever(jwks));
            } catch (MalformedURLException e) {
                throw new IllegalStateException("Invalid Entra endpoint", e);
            }
        }
        validator.setMaxClockSkew(0);
    }

    public VerifiedIdentity verify(String token, OidcTransactionRepository.ConsumedTransaction transaction) {
        Objects.requireNonNull(transaction, "transaction");
        String nonce = transaction.consumeNonce(tenantId, UUID.fromString(clientId));
        VerifiedIdentity identity = verify(token, nonce);
        if (!transaction.isUnexpired() || !identity.expiresAt().isAfter(Instant.now())) {
            throw new SecurityException("Expired authentication transaction");
        }
        return identity;
    }

    VerifiedIdentity verify(String token, String expectedNonce) {
        if (token == null || token.isEmpty() || token.length() > MAX_TOKEN_LENGTH
                || expectedNonce == null || expectedNonce.isEmpty()) {
            throw new SecurityException("Invalid ID token or authentication transaction");
        }
        try {
            var jwt = JWTParser.parse(token);
            IDTokenClaimsSet claims = validator.validate(jwt, new Nonce(expectedNonce));
            var rawClaims = jwt.getJWTClaimsSet();
            var now = new java.util.Date();
            var notBefore = rawClaims.getNotBeforeTime();
            var issuedAt = rawClaims.getIssueTime();
            UUID actualTenant = parseId(claims.getClaim("tid"));
            UUID objectId = parseId(claims.getClaim("oid"));
            List<com.nimbusds.oauth2.sdk.id.Audience> audience = claims.getAudience();
            var azp = claims.getAuthorizedParty();
            if (!tenantId.equals(actualTenant) || !"2.0".equals(claims.getClaim("ver"))
                    || claims.getSubject() == null || claims.getSubject().getValue().isBlank()
                    || claims.getExpirationTime() == null || !claims.getExpirationTime().after(now)
                    || issuedAt == null || issuedAt.after(now)
                    || (rawClaims.getClaim("nbf") != null
                        && (notBefore == null || notBefore.after(now)))
                    || (audience.size() > 1 && azp == null)
                    || (azp != null && !clientId.equals(azp.getValue()))) {
                throw new SecurityException("Invalid ID token claims");
            }
            return new VerifiedIdentity(actualTenant, objectId, claims.getExpirationTime().toInstant());
        } catch (java.text.ParseException | BadJOSEException | JOSEException | IllegalArgumentException e) {
            throw new SecurityException("ID token validation failed");
        }
    }

    private static UUID parseId(Object value) {
        if (!(value instanceof String text)) {
            throw new SecurityException("Invalid ID token identity");
        }
        try {
            UUID id = requireId(UUID.fromString(text));
            if (!id.toString().equalsIgnoreCase(text)) {
                throw new SecurityException("Invalid ID token identity");
            }
            return id;
        } catch (IllegalArgumentException e) {
            throw new SecurityException("Invalid ID token identity");
        }
    }

    private static UUID requireId(UUID id) {
        Objects.requireNonNull(id, "id");
        if (id.getMostSignificantBits() == 0 && id.getLeastSignificantBits() == 0) {
            throw new IllegalArgumentException("Nil ID");
        }
        return id;
    }

    public static final class VerifiedIdentity {
        private final UUID tenantId;
        private final UUID objectId;
        private final Instant expiresAt;

        private VerifiedIdentity(UUID tenantId, UUID objectId, Instant expiresAt) {
            this.tenantId = tenantId;
            this.objectId = objectId;
            this.expiresAt = expiresAt;
        }

        public UUID tenantId() {
            return tenantId;
        }

        public UUID objectId() {
            return objectId;
        }

        public Instant expiresAt() {
            return expiresAt;
        }
    }
}
