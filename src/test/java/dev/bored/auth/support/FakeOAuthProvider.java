package dev.bored.auth.support;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Stands in for Google and GitHub in the real-HTTP sign-in tests: just enough of each provider's endpoints (authorize,
 * token, profile, emails, signing keys) for the application to complete a genuine OAuth 2.0 or OpenID Connect sign-in
 * against it, including the checks the application makes (client credentials, bearer token, ID token signature,
 * issuer, audience and nonce). The tests decide who the next person to sign in is with {@link #willSignInAs}.
 */
public final class FakeOAuthProvider implements AutoCloseable {

    /** Who signs in next: the provider's own id for them, GitHub's login name, and the address the provider reports. */
    public record Person(String subject, String login, String email, boolean emailVerified) {
    }

    /** What Google puts in {@code iss}; the application's registration expects exactly this issuer. */
    private static final String GOOGLE_ISSUER = "https://accounts.google.com";
    private static final String CODE = "fake-authorization-code";
    private static final String GITHUB_TOKEN = "gho_fake_access_token";
    private static final ObjectMapper JSON = new ObjectMapper();

    private interface Endpoint {
        void handle(HttpExchange exchange) throws Exception;
    }

    private final HttpServer server;
    private final RSAKey signingKey;
    private volatile Person person;
    private volatile String nonce;

    public FakeOAuthProvider() {
        try {
            signingKey = new RSAKeyGenerator(2048).keyID("fake-google-key").generate();
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        } catch (IOException | JOSEException e) {
            throw new IllegalStateException("Could not start the fake provider", e);
        }
        route("/github/authorize", this::authorize);
        route("/google/authorize", this::authorize);
        route("/github/token", exchange -> token(exchange, false));
        route("/google/token", exchange -> token(exchange, true));
        route("/google/jwks", exchange -> reply(exchange, 200, new JWKSet(signingKey.toPublicJWK()).toString()));
        route("/github/user", this::githubUser);
        route("/github/user/emails", this::githubEmails);
        server.start();
    }

    public String url() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    public void willSignInAs(Person next) {
        person = next;
    }

    @Override
    public void close() {
        server.stop(0);
    }

    private void route(String path, Endpoint endpoint) {
        server.createContext(path, exchange -> {
            try {
                endpoint.handle(exchange);
            } catch (Exception e) {
                reply(exchange, 500, "{\"error\":\"fake_provider_failure\"}");
            } finally {
                exchange.close();
            }
        });
    }

    /** The person approves at once: back to the application's callback with a code and the state it sent. */
    private void authorize(HttpExchange exchange) throws IOException {
        Map<String, String> query = parameters(exchange.getRequestURI().getRawQuery());
        nonce = query.get("nonce");
        exchange.getResponseHeaders().set("Location", query.get("redirect_uri") + "?code=" + CODE
                + "&state=" + URLEncoder.encode(query.get("state"), StandardCharsets.UTF_8));
        exchange.sendResponseHeaders(302, -1);
    }

    private void token(HttpExchange exchange, boolean openId) throws Exception {
        Map<String, String> form = parameters(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
        String authorization = exchange.getRequestHeaders().getFirst("Authorization");
        if (!CODE.equals(form.get("code")) || authorization == null || !authorization.startsWith("Basic ")) {
            reply(exchange, 400, "{\"error\":\"invalid_grant\"}");
            return;
        }
        String credentials = new String(Base64.getDecoder().decode(authorization.substring("Basic ".length())), StandardCharsets.UTF_8);
        String clientId = URLDecoder.decode(credentials.split(":", 2)[0], StandardCharsets.UTF_8);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("access_token", openId ? "ya29.fake" : GITHUB_TOKEN);
        body.put("token_type", openId ? "Bearer" : "bearer");
        body.put("scope", openId ? "openid email profile" : "read:user,user:email");
        if (openId) {
            body.put("expires_in", 3600);
            body.put("id_token", idToken(clientId));
        }
        reply(exchange, 200, JSON.writeValueAsString(body));
    }

    /** Signed with the key published at {@code /google/jwks}; the nonce is the one the application sent to authorize. */
    private String idToken(String clientId) throws JOSEException {
        Person who = signedInPerson();
        Instant now = Instant.now();
        JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder().issuer(GOOGLE_ISSUER).subject(who.subject()).audience(clientId)
                .issueTime(Date.from(now)).expirationTime(Date.from(now.plusSeconds(300)))
                .claim("nonce", nonce).claim("email_verified", who.emailVerified());
        if (who.email() != null) {
            claims.claim("email", who.email());
        }
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(signingKey.getKeyID()).build(), claims.build());
        jwt.sign(new RSASSASigner(signingKey));
        return jwt.serialize();
    }

    private void githubUser(HttpExchange exchange) throws IOException {
        if (!hasBearerToken(exchange)) {
            reply(exchange, 401, "{\"message\":\"Bad credentials\"}");
            return;
        }
        Person who = signedInPerson();
        // As on GitHub: a numeric id, and an email that is only whatever the person made public (here: nothing).
        reply(exchange, 200, JSON.writeValueAsString(Map.of("id", Long.parseLong(who.subject()), "login", who.login())));
    }

    private void githubEmails(HttpExchange exchange) throws IOException {
        if (!hasBearerToken(exchange)) {
            reply(exchange, 401, "{\"message\":\"Bad credentials\"}");
            return;
        }
        Person who = signedInPerson();
        List<Map<String, Object>> emails = who.email() == null ? List.of()
                : List.of(Map.of("email", who.email(), "primary", true, "verified", who.emailVerified(), "visibility", "private"));
        reply(exchange, 200, JSON.writeValueAsString(emails));
    }

    private Person signedInPerson() {
        Person who = person;
        if (who == null) {
            throw new IllegalStateException("The test did not say who signs in");
        }
        return who;
    }

    private static boolean hasBearerToken(HttpExchange exchange) {
        return ("Bearer " + GITHUB_TOKEN).equals(exchange.getRequestHeaders().getFirst("Authorization"));
    }

    private static Map<String, String> parameters(String encoded) {
        Map<String, String> parameters = new LinkedHashMap<>();
        if (encoded == null || encoded.isEmpty()) {
            return parameters;
        }
        for (String pair : encoded.split("&")) {
            String[] keyAndValue = pair.split("=", 2);
            parameters.put(URLDecoder.decode(keyAndValue[0], StandardCharsets.UTF_8),
                    keyAndValue.length == 2 ? URLDecoder.decode(keyAndValue[1], StandardCharsets.UTF_8) : "");
        }
        return parameters;
    }

    private static void reply(HttpExchange exchange, int status, String json) throws IOException {
        byte[] body = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, body.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(body);
        }
    }
}
