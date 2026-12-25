package dev.bored.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import dev.bored.auth.domain.AccountStatus;
import dev.bored.auth.domain.Credential;
import dev.bored.auth.domain.Role;
import dev.bored.auth.domain.UserAccount;
import dev.bored.auth.repository.ConsumedRefreshTokenRepository;
import dev.bored.auth.repository.CredentialRepository;
import dev.bored.auth.repository.RevokedSessionRepository;
import dev.bored.auth.repository.UserAccountRepository;
import dev.bored.auth.security.Tokens;
import dev.bored.auth.support.AbstractIntegrationTest;
import java.net.CookieManager;
import java.net.HttpCookie;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * Drives the real HTTP flow the Angular app and the gateway will use: authorize, Angular login form post with the
 * CSRF cookie, authorization code with PKCE, token exchange, signature check against the published JWKS, and
 * refresh-token rotation.
 */
class AuthorizationCodeFlowIT extends AbstractIntegrationTest {

    private static final String PASSWORD = "S3cret-passw0rd!";
    private static final ObjectMapper JSON = new ObjectMapper();

    @LocalServerPort
    private int port;
    @Autowired
    private UserAccountRepository accounts;
    @Autowired
    private CredentialRepository credentials;
    @Autowired
    private PasswordEncoder passwordEncoder;
    @Autowired
    private ConsumedRefreshTokenRepository consumedTokens;
    @Autowired
    private RevokedSessionRepository revokedSessions;

    private CookieManager cookies;
    private HttpClient http;
    private String verifier;

    @BeforeEach
    void newBrowser() {
        cookies = new CookieManager();
        http = HttpClient.newBuilder().cookieHandler(cookies).followRedirects(HttpClient.Redirect.NEVER).build();
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        verifier = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    @Test
    void fullFlowIssuesVerifiableEs256TokensWithTheClaimContract() throws Exception {
        UserAccount user = seedUser(Set.of(Role.USER, Role.OWNER), AccountStatus.ACTIVE, Instant.now());

        String code = authorizeAndLogin(user.getEmail());
        JsonNode tokens = exchange("authorization_code", Map.of("code", code, "redirect_uri", REDIRECT_URI, "code_verifier", verifier));

        SignedJWT access = SignedJWT.parse(tokens.get("access_token").asText());
        verifySignature(access);
        JWTClaimsSet claims = access.getJWTClaimsSet();
        assertThat(access.getHeader().getAlgorithm().getName()).isEqualTo("ES256");
        assertThat(claims.getIssuer()).isEqualTo(ISSUER);
        assertThat(claims.getAudience()).containsExactly("bored-api");
        assertThat(claims.getSubject()).isEqualTo(user.getId().toString());
        assertThat(claims.getStringListClaim("roles")).containsExactly("OWNER", "USER");
        assertThat(claims.getStringClaim("email")).isEqualTo(user.getEmail());
        assertThat(claims.getBooleanClaim("email_verified")).isTrue();
        assertThat(claims.getStringListClaim("amr")).containsExactly("pwd");
        assertThat(claims.getJWTID()).isNotBlank();
        assertThat(claims.getStringClaim("sid")).isNotBlank();
        assertThat(claims.getNotBeforeTime()).isNotNull();
        assertThat(claims.getExpirationTime().getTime() - claims.getIssueTime().getTime()).isEqualTo(15 * 60 * 1000L);
        assertThat(claims.getStringListClaim("scope")).contains("openid");

        SignedJWT idToken = SignedJWT.parse(tokens.get("id_token").asText());
        verifySignature(idToken);
        assertThat(idToken.getJWTClaimsSet().getAudience()).containsExactly(CLIENT_ID);
        assertThat(idToken.getJWTClaimsSet().getSubject()).isEqualTo(user.getId().toString());
        assertThat(idToken.getJWTClaimsSet().getStringListClaim("roles")).containsExactly("OWNER", "USER");
    }

    @Test
    void refreshRotatesTheTokenAndTheOldOneStopsWorking() throws Exception {
        UserAccount user = seedUser(Set.of(Role.USER), AccountStatus.ACTIVE, Instant.now());
        String code = authorizeAndLogin(user.getEmail());
        JsonNode first = exchange("authorization_code", Map.of("code", code, "redirect_uri", REDIRECT_URI, "code_verifier", verifier));
        String oldRefresh = first.get("refresh_token").asText();

        JsonNode second = exchange("refresh_token", Map.of("refresh_token", oldRefresh));

        assertThat(second.get("refresh_token").asText()).isNotEqualTo(oldRefresh);
        SignedJWT refreshed = SignedJWT.parse(second.get("access_token").asText());
        verifySignature(refreshed);
        assertThat(refreshed.getJWTClaimsSet().getBooleanClaim("email_verified")).isTrue();
        HttpResponse<String> replay = tokenRequest("refresh_token", Map.of("refresh_token", oldRefresh));
        assertThat(replay.statusCode()).isEqualTo(400);
        assertThat(JSON.readTree(replay.body()).get("error").asText()).isEqualTo("invalid_grant");
    }

    @Test
    void aReplayInsideTheGraceWindowIsRefusedButTheSessionKeepsWorking() throws Exception {
        UserAccount user = seedUser(Set.of(Role.USER), AccountStatus.ACTIVE, Instant.now());
        JsonNode first = exchange("authorization_code",
                Map.of("code", authorizeAndLogin(user.getEmail()), "redirect_uri", REDIRECT_URI, "code_verifier", verifier));
        String oldRefresh = first.get("refresh_token").asText();
        JsonNode second = exchange("refresh_token", Map.of("refresh_token", oldRefresh));

        HttpResponse<String> replay = tokenRequest("refresh_token", Map.of("refresh_token", oldRefresh));

        assertThat(replay.statusCode()).isEqualTo(400);
        assertThat(exchange("refresh_token", Map.of("refresh_token", second.get("refresh_token").asText())).get("access_token")).isNotNull();
    }

    @Test
    void aReplayAfterTheGraceWindowRevokesTheWholeSessionAndDenylistsItsSid() throws Exception {
        UserAccount user = seedUser(Set.of(Role.USER), AccountStatus.ACTIVE, Instant.now());
        JsonNode first = exchange("authorization_code",
                Map.of("code", authorizeAndLogin(user.getEmail()), "redirect_uri", REDIRECT_URI, "code_verifier", verifier));
        String oldRefresh = first.get("refresh_token").asText();
        JsonNode second = exchange("refresh_token", Map.of("refresh_token", oldRefresh));
        String sid = SignedJWT.parse(second.get("access_token").asText()).getJWTClaimsSet().getStringClaim("sid");
        var record = consumedTokens.findById(Tokens.sha256Hex(oldRefresh)).orElseThrow();
        record.setConsumedAt(Instant.now().minusSeconds(60));
        consumedTokens.save(record);

        HttpResponse<String> replay = tokenRequest("refresh_token", Map.of("refresh_token", oldRefresh));

        assertThat(replay.statusCode()).isEqualTo(400);
        HttpResponse<String> newOne = tokenRequest("refresh_token", Map.of("refresh_token", second.get("refresh_token").asText()));
        assertThat(newOne.statusCode()).as("the thief's and the owner's refresh tokens are both dead").isEqualTo(400);
        assertThat(revokedSessions.existsById(sid)).isTrue();
        assertThat(JSON.readTree(getJson(base() + "/api/revoked-sessions").body()).get("sids").toString()).contains(sid);
    }

    @Test
    void theRevokedSessionListIsPublicShortLivedAndEmptyWhenNothingIsRevoked() throws Exception {
        HttpResponse<String> response = getJson(base() + "/api/revoked-sessions");

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.headers().firstValue("Cache-Control").orElse("")).contains("max-age=5");
        assertThat(JSON.readTree(response.body()).get("sids").isArray()).isTrue();
    }

    @Test
    void roleChangesAreVisibleOnTheNextRefresh() throws Exception {
        UserAccount user = seedUser(Set.of(Role.USER), AccountStatus.ACTIVE, Instant.now());
        String code = authorizeAndLogin(user.getEmail());
        JsonNode first = exchange("authorization_code", Map.of("code", code, "redirect_uri", REDIRECT_URI, "code_verifier", verifier));

        user.getRoles().add(Role.MODERATOR);
        accounts.save(user);
        JsonNode second = exchange("refresh_token", Map.of("refresh_token", first.get("refresh_token").asText()));

        assertThat(SignedJWT.parse(second.get("access_token").asText()).getJWTClaimsSet().getStringListClaim("roles"))
                .containsExactly("MODERATOR", "USER");
    }

    @Test
    void wrongPasswordSendsTheBrowserBackToTheAngularLoginWithAnError() throws Exception {
        UserAccount user = seedUser(Set.of(Role.USER), AccountStatus.ACTIVE, Instant.now());
        startAuthorization();

        HttpResponse<String> response = postLogin(user.getEmail(), "not-the-password", xsrf());

        assertThat(response.statusCode()).isEqualTo(302);
        assertThat(location(response)).isEqualTo(FRONTEND_URL + "/login?error");
    }

    @Test
    void anUnverifiedAccountWithTheRightPasswordIsToldToVerifyAndGetsNoSession() throws Exception {
        UserAccount user = seedUser(Set.of(Role.USER), AccountStatus.ACTIVE, null);
        startAuthorization();

        HttpResponse<String> response = postLogin(user.getEmail(), PASSWORD, xsrf());

        assertThat(location(response)).isEqualTo(FRONTEND_URL + "/login?error=unverified");
        assertThat(location(get(authorizeUrl()))).isEqualTo(FRONTEND_URL + "/login");
        UserAccount after = accounts.findByEmail(user.getEmail()).orElseThrow();
        assertThat(after.getLastLoginAt()).isNull();
        assertThat(after.getFailedLoginCount()).isZero();
    }

    @Test
    void anUnverifiedAccountWithAWrongPasswordGetsTheGenericErrorSoItsExistenceStaysHidden() throws Exception {
        UserAccount user = seedUser(Set.of(Role.USER), AccountStatus.ACTIVE, null);
        startAuthorization();

        HttpResponse<String> response = postLogin(user.getEmail(), "not-the-password", xsrf());

        assertThat(location(response)).isEqualTo(FRONTEND_URL + "/login?error");
    }

    @Test
    void disabledAccountCannotLogIn() throws Exception {
        UserAccount user = seedUser(Set.of(Role.USER), AccountStatus.DISABLED, Instant.now());
        startAuthorization();

        HttpResponse<String> response = postLogin(user.getEmail(), PASSWORD, xsrf());

        assertThat(location(response)).isEqualTo(FRONTEND_URL + "/login?error");
    }

    @Test
    void loginWithoutTheCsrfTokenIsRejectedAndDoesNotAuthenticate() throws Exception {
        UserAccount user = seedUser(Set.of(Role.USER), AccountStatus.ACTIVE, Instant.now());
        startAuthorization();

        HttpResponse<String> response = postLogin(user.getEmail(), PASSWORD, null);

        assertThat(response.headers().firstValue("Location").orElse("")).doesNotContain("/oauth2/authorize");
        HttpResponse<String> retry = get(authorizeUrl());
        assertThat(location(retry)).isEqualTo(FRONTEND_URL + "/login");
    }

    @Test
    void tokenEndpointRejectsAWrongClientSecret() throws Exception {
        HttpResponse<String> response = http.send(HttpRequest.newBuilder(URI.create(base() + "/oauth2/token"))
                .header("Authorization", "Basic " + Base64.getEncoder().encodeToString((CLIENT_ID + ":wrong").getBytes(StandardCharsets.UTF_8)))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("grant_type=refresh_token&refresh_token=x")).build(), HttpResponse.BodyHandlers.ofString());

        assertThat(response.statusCode()).isEqualTo(401);
    }

    @Test
    void authorizeWithoutPkceIsRejected() throws Exception {
        String url = base() + "/oauth2/authorize?response_type=code&client_id=" + CLIENT_ID + "&scope=openid&state=s&redirect_uri="
                + enc(REDIRECT_URI);
        HttpResponse<String> response = get(url);

        assertThat(response.statusCode()).isEqualTo(302);
        assertThat(location(response)).contains("error=invalid_request");
    }

    @Test
    void fiveWrongPasswordsLockTheAccountEvenAgainstTheRightPasswordUntilTheLockExpires() throws Exception {
        UserAccount user = seedUser(Set.of(Role.USER), AccountStatus.ACTIVE, Instant.now());
        startAuthorization();

        for (int attempt = 0; attempt < 5; attempt++) {
            HttpResponse<String> rejected = postLogin(user.getEmail(), "wrong-password-" + attempt, xsrf());
            assertThat(location(rejected)).isEqualTo(FRONTEND_URL + "/login?error");
        }

        UserAccount locked = accounts.findByEmail(user.getEmail()).orElseThrow();
        assertThat(locked.getLockedUntil()).isAfter(Instant.now());
        assertThat(locked.getFailedLoginCount()).isZero();
        assertThat(location(postLogin(user.getEmail(), PASSWORD, xsrf()))).isEqualTo(FRONTEND_URL + "/login?error");

        locked.setLockedUntil(Instant.now().minusSeconds(1));
        accounts.save(locked);
        HttpResponse<String> accepted = postLogin(user.getEmail(), PASSWORD, xsrf());

        assertThat(location(accepted)).startsWith(base() + "/oauth2/authorize");
        UserAccount after = accounts.findByEmail(user.getEmail()).orElseThrow();
        assertThat(after.getLockedUntil()).isNull();
        assertThat(after.getLastLoginAt()).isNotNull();
    }

    @Test
    void aSuccessfulLoginClearsEarlierFailures() throws Exception {
        UserAccount user = seedUser(Set.of(Role.USER), AccountStatus.ACTIVE, Instant.now());
        startAuthorization();
        postLogin(user.getEmail(), "wrong-password-1", xsrf());
        postLogin(user.getEmail(), "wrong-password-2", xsrf());
        assertThat(accounts.findByEmail(user.getEmail()).orElseThrow().getFailedLoginCount()).isEqualTo(2);

        postLogin(user.getEmail(), PASSWORD, xsrf());

        assertThat(accounts.findByEmail(user.getEmail()).orElseThrow().getFailedLoginCount()).isZero();
    }

    @Test
    void aDirectSignInStartsTheGatewaysSignInAndTheAuthorizeRequestThatFollowsNeedsNoSecondLogin() throws Exception {
        UserAccount user = seedUser(Set.of(Role.USER), AccountStatus.ACTIVE, Instant.now());
        getJson(base() + "/api/csrf");

        HttpResponse<String> response = postLogin(user.getEmail(), PASSWORD, xsrf());

        assertThat(response.statusCode()).isEqualTo(302);
        assertThat(location(response)).isEqualTo(GATEWAY_URL + "/oauth2/authorization/bored");
        // What the gateway does next: this session is already authenticated, so authorize answers with a code.
        HttpResponse<String> authorized = get(authorizeUrl());
        assertThat(location(authorized)).startsWith(REDIRECT_URI + "?").contains("code=");
    }

    @Test
    void logoutWithTheIdTokenHintEndsTheAuthSessionAndSendsTheBrowserBackToTheSite() throws Exception {
        UserAccount user = seedUser(Set.of(Role.USER), AccountStatus.ACTIVE, Instant.now());
        String code = authorizeAndLogin(user.getEmail());
        JsonNode tokens = exchange("authorization_code", Map.of("code", code, "redirect_uri", REDIRECT_URI, "code_verifier", verifier));
        String idToken = tokens.get("id_token").asText();

        HttpResponse<String> logout = get(base() + "/connect/logout?id_token_hint=" + enc(idToken)
                + "&post_logout_redirect_uri=" + enc(FRONTEND_URL));

        assertThat(logout.statusCode()).as(logout.body()).isEqualTo(302);
        assertThat(location(logout)).startsWith(FRONTEND_URL);
        // The auth session is gone: authorizing again needs a fresh sign-in instead of returning a code.
        HttpResponse<String> again = get(authorizeUrl());
        assertThat(location(again)).isEqualTo(FRONTEND_URL + "/login");
    }

    @Test
    void theIdTokenKeepsSpringsOwnSidSoLogoutCanCheckItAndOnlyTheAccessTokenCarriesTheRevocationSid() throws Exception {
        UserAccount user = seedUser(Set.of(Role.USER), AccountStatus.ACTIVE, Instant.now());
        String code = authorizeAndLogin(user.getEmail());
        JsonNode tokens = exchange("authorization_code", Map.of("code", code, "redirect_uri", REDIRECT_URI, "code_verifier", verifier));

        String accessSid = SignedJWT.parse(tokens.get("access_token").asText()).getJWTClaimsSet().getStringClaim("sid");
        String idSid = SignedJWT.parse(tokens.get("id_token").asText()).getJWTClaimsSet().getStringClaim("sid");

        assertThat(accessSid).isNotBlank();
        assertThat(idSid).isNotEqualTo(accessSid);
    }

    private String base() {
        return "http://localhost:" + port;
    }

    private UserAccount seedUser(Set<Role> roles, AccountStatus status, Instant verifiedAt) {
        UserAccount account = new UserAccount(UUID.randomUUID() + "@test.example", roles);
        account.setStatus(status);
        account.setEmailVerifiedAt(verifiedAt);
        account = accounts.save(account);
        credentials.save(new Credential(account.getId(), passwordEncoder.encode(PASSWORD)));
        return account;
    }

    /** First hop of the BFF flow: the browser asks to authorize and is sent to the Angular login page. */
    private void startAuthorization() throws Exception {
        HttpResponse<String> response = get(authorizeUrl());

        assertThat(response.statusCode()).isEqualTo(302);
        assertThat(location(response)).isEqualTo(FRONTEND_URL + "/login");
        assertThat(xsrf()).isNotBlank();
    }

    private String authorizeUrl() throws Exception {
        String challenge = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        return base() + "/oauth2/authorize?response_type=code&client_id=" + CLIENT_ID + "&scope=" + enc("openid profile email")
                + "&state=state-123&redirect_uri=" + enc(REDIRECT_URI) + "&code_challenge=" + challenge + "&code_challenge_method=S256";
    }

    /** Runs authorize, the Angular form post, and the redirect back; returns the authorization code. */
    private String authorizeAndLogin(String email) throws Exception {
        startAuthorization();
        HttpResponse<String> login = postLogin(email, PASSWORD, xsrf());
        assertThat(login.statusCode()).isEqualTo(302);
        assertThat(location(login)).startsWith(base() + "/oauth2/authorize");

        HttpResponse<String> authorized = get(location(login));

        assertThat(authorized.statusCode()).isEqualTo(302);
        String redirect = location(authorized);
        assertThat(redirect).startsWith(REDIRECT_URI + "?");
        var params = UriComponentsBuilder.fromUriString(redirect).build().getQueryParams();
        assertThat(params.getFirst("state")).isEqualTo("state-123");
        return params.getFirst("code");
    }

    private HttpResponse<String> postLogin(String email, String password, String csrf) throws Exception {
        String body = "username=" + enc(email) + "&password=" + enc(password) + (csrf == null ? "" : "&_csrf=" + enc(csrf));
        return http.send(HttpRequest.newBuilder(URI.create(base() + "/login"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private JsonNode exchange(String grantType, Map<String, String> params) throws Exception {
        HttpResponse<String> response = tokenRequest(grantType, params);
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        return JSON.readTree(response.body());
    }

    private HttpResponse<String> tokenRequest(String grantType, Map<String, String> params) throws Exception {
        String form = "grant_type=" + grantType + params.entrySet().stream()
                .map(entry -> "&" + entry.getKey() + "=" + enc(entry.getValue())).collect(Collectors.joining());
        return http.send(HttpRequest.newBuilder(URI.create(base() + "/oauth2/token"))
                .header("Authorization", "Basic " + Base64.getEncoder().encodeToString((CLIENT_ID + ":" + CLIENT_SECRET).getBytes(StandardCharsets.UTF_8)))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private void verifySignature(SignedJWT jwt) throws Exception {
        HttpResponse<String> jwks = getJson(base() + "/oauth2/jwks");
        ECKey key = (ECKey) JWKSet.parse(jwks.body()).getKeyByKeyId(jwt.getHeader().getKeyID());
        assertThat(key).as("key published under kid " + jwt.getHeader().getKeyID()).isNotNull();
        assertThat(jwt.verify(new ECDSAVerifier(key.toECPublicKey()))).isTrue();
    }

    private HttpResponse<String> get(String url) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create(url))
                        .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8").GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> getJson(String url) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create(url)).header("Accept", "application/json").GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private String xsrf() {
        List<HttpCookie> all = cookies.getCookieStore().getCookies();
        return all.stream().filter(cookie -> cookie.getName().equals("__Host-XSRF-TOKEN")).map(HttpCookie::getValue).findFirst().orElse(null);
    }

    private static String location(HttpResponse<?> response) {
        return response.headers().firstValue("Location").orElseThrow();
    }

    private static String enc(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
