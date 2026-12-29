package org.idempiere.entrasync;

import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.function.Consumer;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;

public final class EntraIdTokenVerifierTest {
    private static final UUID TENANT = UUID.fromString("00000000-0000-0000-0000-000000000001");
    private static final UUID CLIENT = UUID.fromString("00000000-0000-0000-0000-000000000002");
    private static final UUID OBJECT = UUID.fromString("00000000-0000-0000-0000-000000000003");
    private static final UUID OTHER = UUID.fromString("00000000-0000-0000-0000-000000000004");
    private static final String NONCE = "fixture-server-side-nonce";
    private static final String ISSUER = "https://login.microsoftonline.com/" + TENANT + "/v2.0";

    public static void main(String[] args) throws Exception {
        RSAKey trusted = new RSAKeyGenerator(2048).keyID("fixture").generate();
        RSAKey other = new RSAKeyGenerator(2048).keyID("fixture").generate();
        var verifier = new EntraIdTokenVerifier(TENANT, CLIENT, new JWKSet(trusted.toPublicJWK()));
        var identity = verifier.verify(token(trusted, b -> {}), NONCE);
        equal(identity.tenantId(), TENANT);
        equal(identity.objectId(), OBJECT);
        if (!identity.expiresAt().isAfter(java.time.Instant.now())) {
            throw new AssertionError("Expected unexpired identity");
        }

        rejects(() -> verifier.verify(token(other, b -> {}), NONCE));
        var wrongAlgorithm = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS384)
                .keyID("fixture").build(), claims().build());
        wrongAlgorithm.sign(new RSASSASigner(trusted));
        rejects(() -> verifier.verify(wrongAlgorithm.serialize(), NONCE));
        rejects(() -> verifier.verify(new PlainJWT(claims().build()).serialize(), NONCE));
        rejects(() -> verifier.verify(token(trusted, b -> b.issuer(ISSUER + "/wrong")), NONCE));
        rejects(() -> verifier.verify(token(trusted, b -> b.audience(OTHER.toString())), NONCE));
        rejects(() -> verifier.verify(token(trusted, b -> b.expirationTime(new Date(0))), NONCE));
        rejects(() -> verifier.verify(token(trusted, b -> b.notBeforeTime(new Date(
                System.currentTimeMillis() + 600000))), NONCE));
        rejects(() -> verifier.verify(token(trusted, b -> b.issueTime(new Date(
                System.currentTimeMillis() + 600000))), NONCE));
        rejects(() -> verifier.verify(token(trusted, b -> b.issueTime(null)), NONCE));
        rejects(() -> verifier.verify(token(trusted, b -> b.claim("nonce", "wrong")), NONCE));
        rejects(() -> verifier.verify(token(trusted, b -> b.claim("nonce", null)), NONCE));
        rejects(() -> verifier.verify(token(trusted, b -> b.claim("tid", OTHER.toString())), NONCE));
        rejects(() -> verifier.verify(token(trusted, b -> b.claim("tid", 123)), NONCE));
        rejects(() -> verifier.verify(token(trusted, b -> b.claim("oid", null)), NONCE));
        rejects(() -> verifier.verify(token(trusted, b -> b.claim("oid", "1-2-3-4-5")), NONCE));
        rejects(() -> verifier.verify(token(trusted, b -> b.claim("oid",
                "00000000-0000-0000-0000-000000000000")), NONCE));
        rejects(() -> verifier.verify(token(trusted, b -> b.claim("ver", "1.0")), NONCE));
        rejects(() -> verifier.verify(token(trusted, b -> b.subject("")), NONCE));
        rejects(() -> verifier.verify(token(trusted, b -> b.claim("azp", OTHER.toString())), NONCE));
        rejects(() -> verifier.verify(token(trusted, b -> b.audience(List.of(
                CLIENT.toString(), OTHER.toString()))), NONCE));
        verifier.verify(token(trusted, b -> b.audience(List.of(CLIENT.toString(), OTHER.toString()))
                .claim("azp", CLIENT.toString())), NONCE);
        rejects(() -> verifier.verify(token(trusted, b -> {}), ""));
        rejects(() -> verifier.verify("x".repeat(16385), NONCE));
        rejects(() -> verifier.verify("not-a-token", NONCE));
        System.out.println("EntraIdTokenVerifier: all tests passed");
    }

    private static JWTClaimsSet.Builder claims() {
        long now = System.currentTimeMillis();
        return new JWTClaimsSet.Builder().issuer(ISSUER).subject("fixture-subject")
                .audience(CLIENT.toString()).issueTime(new Date(now))
                .expirationTime(new Date(now + 600000)).claim("nonce", NONCE)
                .claim("tid", TENANT.toString()).claim("oid", OBJECT.toString()).claim("ver", "2.0");
    }

    static EntraIdTokenVerifier.VerifiedIdentity verifiedIdentity(UUID tenant, UUID object) throws Exception {
        RSAKey key = new RSAKeyGenerator(2048).keyID("fixture").generate();
        long now = System.currentTimeMillis();
        var claims = new JWTClaimsSet.Builder()
                .issuer("https://login.microsoftonline.com/" + tenant + "/v2.0")
                .subject("fixture-subject").audience(CLIENT.toString()).issueTime(new Date(now))
                .expirationTime(new Date(now + 600000)).claim("nonce", NONCE)
                .claim("tid", tenant.toString()).claim("oid", object.toString()).claim("ver", "2.0");
        var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("fixture").build(),
                claims.build());
        jwt.sign(new RSASSASigner(key));
        return new EntraIdTokenVerifier(tenant, CLIENT, new JWKSet(key.toPublicJWK()))
                .verify(jwt.serialize(), NONCE);
    }

    private static String token(RSAKey key, Consumer<JWTClaimsSet.Builder> changes) throws Exception {
        var builder = claims();
        changes.accept(builder);
        var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("fixture").build(),
                builder.build());
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }

    private static void rejects(Checked action) throws Exception {
        try {
            action.run();
        } catch (SecurityException expected) {
            return;
        }
        throw new AssertionError("Expected token rejection");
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
