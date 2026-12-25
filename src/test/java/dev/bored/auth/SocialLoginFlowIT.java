package dev.bored.auth;

import static dev.bored.auth.support.TestBrowser.encode;
import static dev.bored.auth.support.TestBrowser.location;
import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import dev.bored.auth.domain.AccountStatus;
import dev.bored.auth.domain.Credential;
import dev.bored.auth.domain.FederatedIdentityId;
import dev.bored.auth.domain.Role;
import dev.bored.auth.domain.UserAccount;
import dev.bored.auth.repository.CredentialRepository;
import dev.bored.auth.repository.FederatedIdentityRepository;
import dev.bored.auth.repository.UserAccountRepository;
import dev.bored.auth.security.GitHubEmailOAuth2UserService;
import dev.bored.auth.support.AbstractIntegrationTest;
import dev.bored.auth.support.FakeOAuthProvider;
import dev.bored.auth.support.FakeOAuthProvider.Person;
import dev.bored.auth.support.TestBrowser;
import java.net.URI;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.security.config.oauth2.client.CommonOAuth2Provider;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.test.context.TestPropertySource;
import org.springframework.web.client.RestClient;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * Signing in with Google and GitHub over real HTTP, against a stand-in provider that speaks both protocols. The browser
 * goes the way it does in production (authorize, the provider button, the provider, the callback, the code, the token),
 * so this covers the real Spring Security login filter, the success handler, the account rules, the database, and the
 * tokens that come out. Only the provider's URLs are replaced.
 */
@TestPropertySource(properties = {
        "bored.auth.social.github.client-id=" + SocialLoginFlowIT.GITHUB_CLIENT_ID,
        "bored.auth.social.github.client-secret=fake-github-secret",
        "bored.auth.social.google.client-id=" + SocialLoginFlowIT.GOOGLE_CLIENT_ID,
        "bored.auth.social.google.client-secret=fake-google-secret",
        // Every sign-in here starts from one address; the limit itself is covered by RateLimitIT.
        "bored.auth.rate-limit.social-per-minute=100000"
})
class SocialLoginFlowIT extends AbstractIntegrationTest {

    static final String GITHUB_CLIENT_ID = "fake-github-id";
    static final String GOOGLE_CLIENT_ID = "fake-google-id";

    private static final String PASSWORD = "S3cret-passw0rd!";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final FakeOAuthProvider PROVIDER = new FakeOAuthProvider();

    /** Points the registrations at the stand-in; the success handler, the services and the chain are the real ones. */
    @TestConfiguration(proxyBeanMethods = false)
    static class FakeProviderConfig {

        @Bean
        @Primary
        ClientRegistrationRepository fakeProviderRegistrations() {
            String callback = ISSUER + "/login/oauth2/code/{registrationId}";
            ClientRegistration google = CommonOAuth2Provider.GOOGLE.getBuilder("google")
                    .clientId(GOOGLE_CLIENT_ID).clientSecret("fake-google-secret").redirectUri(callback)
                    .scope("openid", "email", "profile")
                    .authorizationUri(PROVIDER.url() + "/google/authorize").tokenUri(PROVIDER.url() + "/google/token")
                    .jwkSetUri(PROVIDER.url() + "/google/jwks").userInfoUri(PROVIDER.url() + "/google/userinfo").build();
            ClientRegistration github = CommonOAuth2Provider.GITHUB.getBuilder("github")
                    .clientId(GITHUB_CLIENT_ID).clientSecret("fake-github-secret").redirectUri(callback)
                    .scope("read:user", "user:email")
                    .authorizationUri(PROVIDER.url() + "/github/authorize").tokenUri(PROVIDER.url() + "/github/token")
                    .userInfoUri(PROVIDER.url() + "/github/user").build();
            return new InMemoryClientRegistrationRepository(google, github);
        }

        @Bean
        @Primary
        GitHubEmailOAuth2UserService fakeGitHubUserService() {
            return new GitHubEmailOAuth2UserService(new DefaultOAuth2UserService(), RestClient.create(),
                    PROVIDER.url() + "/github/user/emails");
        }
    }

    @LocalServerPort
    private int port;
    @Autowired
    private UserAccountRepository accounts;
    @Autowired
    private CredentialRepository credentials;
    @Autowired
    private FederatedIdentityRepository identities;
    @Autowired
    private PasswordEncoder passwordEncoder;

    private TestBrowser browser;
    private String verifier;

    @BeforeEach
    void newBrowser() {
        browser = new TestBrowser();
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        verifier = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    @AfterAll
    static void stopProvider() {
        PROVIDER.close();
    }

    @Test
    void aFirstGitHubSignInCreatesAVerifiedAccountWithoutAPasswordAndTokensSayFedEvenAfterARefresh() throws Exception {
        Person person = github(newEmail(), true);
        PROVIDER.willSignInAs(person);

        JsonNode tokens = signInThrough("github");

        UserAccount account = accounts.findByEmail(person.email()).orElseThrow();
        assertThat(account.getEmailVerifiedAt()).isNotNull();
        assertThat(account.getLastLoginAt()).isNotNull();
        assertThat(account.getRoles()).containsExactly(Role.USER);
        assertThat(credentials.existsById(account.getId())).isFalse();
        assertThat(identities.findById(new FederatedIdentityId("github", person.subject())))
                .hasValueSatisfying(identity -> assertThat(identity.getUserId()).isEqualTo(account.getId()));
        JWTClaimsSet claims = claims(tokens);
        assertThat(claims.getSubject()).isEqualTo(account.getId().toString());
        assertThat(claims.getStringListClaim("amr")).containsExactly("fed");
        assertThat(claims.getStringListClaim("roles")).containsExactly("USER");
        assertThat(claims.getStringClaim("email")).isEqualTo(person.email());
        assertThat(claims.getBooleanClaim("email_verified")).isTrue();
        JsonNode refreshed = exchange("refresh_token", Map.of("refresh_token", tokens.get("refresh_token").asText()));
        assertThat(claims(refreshed).getStringListClaim("amr")).containsExactly("fed");
    }

    @Test
    void aGoogleSignInCompletesTheOpenIdFlowAndLinksTheGoogleSubject() throws Exception {
        Person person = google(newEmail(), true);
        PROVIDER.willSignInAs(person);

        JWTClaimsSet claims = claims(signInThrough("google"));

        UserAccount account = accounts.findByEmail(person.email()).orElseThrow();
        assertThat(claims.getSubject()).isEqualTo(account.getId().toString());
        assertThat(claims.getStringListClaim("amr")).containsExactly("fed");
        assertThat(identities.findById(new FederatedIdentityId("google", person.subject()))).isPresent();
    }

    @Test
    void aSignInStartedFromTheProviderButtonAloneContinuesAtTheGatewaysSignIn() throws Exception {
        PROVIDER.willSignInAs(github(newEmail(), true));

        HttpResponse<String> back = signInAtProvider("github");

        assertThat(back.statusCode()).isEqualTo(302);
        assertThat(location(back)).isEqualTo(GATEWAY_URL + "/oauth2/authorization/bored");
        // What the gateway does next: this session is signed in, so authorize answers with a code and needs no second sign-in.
        assertThat(location(browser.get(authorizeUrl()))).startsWith(REDIRECT_URI + "?").contains("code=");
    }

    @Test
    void theSameProviderIdentityIsTheSameAccountEvenWhenItsEmailChanges() throws Exception {
        Person before = github(newEmail(), true);
        PROVIDER.willSignInAs(before);
        String accountId = claims(signInThrough("github")).getSubject();
        newBrowser();
        String changed = newEmail();
        PROVIDER.willSignInAs(new Person(before.subject(), before.login(), changed, true));

        String again = claims(signInThrough("github")).getSubject();

        assertThat(again).isEqualTo(accountId);
        assertThat(accounts.findByEmail(changed)).isEmpty();
    }

    @Test
    void aVerifiedAccountWithTheSameAddressIsLinkedAndKeepsItsPassword() throws Exception {
        UserAccount existing = seedAccount(newEmail(), Instant.now(), AccountStatus.ACTIVE);
        Person person = github(existing.getEmail(), true);
        PROVIDER.willSignInAs(person);

        String subject = claims(signInThrough("github")).getSubject();

        assertThat(subject).isEqualTo(existing.getId().toString());
        assertThat(credentials.existsById(existing.getId())).isTrue();
        assertThat(identities.findById(new FederatedIdentityId("github", person.subject()))).isPresent();
    }

    @Test
    void anUnverifiedAccountBecomesVerifiedAndLosesThePasswordWhoeverSetItBefore() throws Exception {
        UserAccount squatted = seedAccount(newEmail(), null, AccountStatus.ACTIVE);
        PROVIDER.willSignInAs(github(squatted.getEmail(), true));

        claims(signInThrough("github"));

        assertThat(accounts.findById(squatted.getId()).orElseThrow().getEmailVerifiedAt()).isNotNull();
        assertThat(credentials.existsById(squatted.getId())).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"github", "google"})
    void aProviderThatDoesNotVouchForTheAddressIsRefusedAndNobodyIsSignedIn(String provider) throws Exception {
        Person person = person(provider, newEmail(), false);
        PROVIDER.willSignInAs(person);
        startAuthorization();

        HttpResponse<String> back = signInAtProvider(provider);

        assertThat(location(back)).isEqualTo(FRONTEND_URL + "/login?error=sso");
        assertThat(accounts.findByEmail(person.email())).isEmpty();
        assertThat(identities.findById(new FederatedIdentityId(provider, person.subject()))).isEmpty();
        assertThat(location(browser.get(authorizeUrl()))).isEqualTo(FRONTEND_URL + "/login");
    }

    @Test
    void aDisabledAccountIsRefusedAndNeverLinked() throws Exception {
        UserAccount disabled = seedAccount(newEmail(), Instant.now(), AccountStatus.DISABLED);
        Person person = github(disabled.getEmail(), true);
        PROVIDER.willSignInAs(person);
        startAuthorization();

        HttpResponse<String> back = signInAtProvider("github");

        assertThat(location(back)).isEqualTo(FRONTEND_URL + "/login?error=sso");
        assertThat(identities.findById(new FederatedIdentityId("github", person.subject()))).isEmpty();
        assertThat(location(browser.get(authorizeUrl()))).isEqualTo(FRONTEND_URL + "/login");
    }

    @Test
    void aDeniedOrForgedCallbackEndsOnTheLoginPageWithTheSignInError() throws Exception {
        PROVIDER.willSignInAs(github(newEmail(), true));
        String state = stateOfNewSignInAtProvider();

        HttpResponse<String> denied = browser.get(base() + "/login/oauth2/code/github?error=access_denied&state=" + state);

        assertThat(location(denied)).isEqualTo(FRONTEND_URL + "/login?error=sso");
        stateOfNewSignInAtProvider();
        HttpResponse<String> forged = browser.get(base() + "/login/oauth2/code/github?code=any&state=forged");
        assertThat(location(forged)).isEqualTo(FRONTEND_URL + "/login?error=sso");
    }

    @Test
    void logoutWithTheIdTokenHintStillEndsTheSessionAfterASocialSignIn() throws Exception {
        PROVIDER.willSignInAs(github(newEmail(), true));
        JsonNode tokens = signInThrough("github");

        HttpResponse<String> logout = browser.get(base() + "/connect/logout?id_token_hint=" + encode(tokens.get("id_token").asText())
                + "&post_logout_redirect_uri=" + encode(FRONTEND_URL));

        assertThat(logout.statusCode()).as(logout.body()).isEqualTo(302);
        assertThat(location(logout)).startsWith(FRONTEND_URL);
        // The auth session is gone: authorizing again needs a fresh sign-in instead of returning a code.
        assertThat(location(browser.get(authorizeUrl()))).isEqualTo(FRONTEND_URL + "/login");
    }

    private String base() {
        return "http://localhost:" + port;
    }

    private static String newEmail() {
        return UUID.randomUUID() + "@test.example";
    }

    private static Person github(String email, boolean verified) {
        return new Person(String.valueOf(ThreadLocalRandom.current().nextLong(10_000_000L, 90_000_000L)), "octo", email, verified);
    }

    private static Person google(String email, boolean verified) {
        return new Person(String.valueOf(ThreadLocalRandom.current().nextLong(100_000_000_000L, 900_000_000_000L)), null, email, verified);
    }

    private static Person person(String provider, String email, boolean verified) {
        return provider.equals("github") ? github(email, verified) : google(email, verified);
    }

    private UserAccount seedAccount(String email, Instant verifiedAt, AccountStatus status) {
        UserAccount account = new UserAccount(email, Set.of(Role.USER));
        account.setEmailVerifiedAt(verifiedAt);
        account.setStatus(status);
        account = accounts.save(account);
        credentials.save(new Credential(account.getId(), passwordEncoder.encode(PASSWORD)));
        return account;
    }

    /** First hop of the BFF flow: the browser asks to authorize and is sent to the Angular login page. */
    private void startAuthorization() throws Exception {
        HttpResponse<String> response = browser.get(authorizeUrl());

        assertThat(response.statusCode()).isEqualTo(302);
        assertThat(location(response)).isEqualTo(FRONTEND_URL + "/login");
    }

    private String authorizeUrl() throws Exception {
        String challenge = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        return base() + "/oauth2/authorize?response_type=code&client_id=" + CLIENT_ID + "&scope=" + encode("openid profile email")
                + "&state=state-123&redirect_uri=" + encode(REDIRECT_URI) + "&code_challenge=" + challenge + "&code_challenge_method=S256";
    }

    /** The provider button on the login page: sends the browser to the provider, which sends it straight back. */
    private HttpResponse<String> signInAtProvider(String provider) throws Exception {
        HttpResponse<String> toProvider = browser.get(base() + "/oauth2/authorization/" + provider);
        assertThat(toProvider.statusCode()).isEqualTo(302);
        assertThat(location(toProvider)).startsWith(PROVIDER.url() + "/" + provider + "/authorize?");
        URI callback = URI.create(location(browser.get(location(toProvider))));
        assertThat(callback.getPath()).isEqualTo("/login/oauth2/code/" + provider);
        // The registered callback is the public https address; the test reaches the same path on its own port.
        return browser.get(base() + callback.getPath() + "?" + callback.getRawQuery());
    }

    /** Starts a GitHub sign-in and stops at the provider; returns the state the application expects back. */
    private String stateOfNewSignInAtProvider() throws Exception {
        HttpResponse<String> toProvider = browser.get(base() + "/oauth2/authorization/github");
        assertThat(toProvider.statusCode()).isEqualTo(302);
        return UriComponentsBuilder.fromUriString(location(toProvider)).build().getQueryParams().getFirst("state");
    }

    /** Authorize, sign in at the provider, and follow the saved authorize request to the code; returns the tokens. */
    private JsonNode signInThrough(String provider) throws Exception {
        startAuthorization();
        HttpResponse<String> back = signInAtProvider(provider);
        assertThat(back.statusCode()).isEqualTo(302);
        assertThat(location(back)).startsWith(base() + "/oauth2/authorize");
        String redirect = location(browser.get(location(back)));
        assertThat(redirect).startsWith(REDIRECT_URI + "?");
        String code = UriComponentsBuilder.fromUriString(redirect).build().getQueryParams().getFirst("code");
        return exchange("authorization_code", Map.of("code", code, "redirect_uri", REDIRECT_URI, "code_verifier", verifier));
    }

    private JsonNode exchange(String grantType, Map<String, String> params) throws Exception {
        String form = "grant_type=" + grantType + params.entrySet().stream()
                .map(entry -> "&" + entry.getKey() + "=" + encode(entry.getValue())).collect(Collectors.joining());
        String basic = "Basic " + Base64.getEncoder().encodeToString((CLIENT_ID + ":" + CLIENT_SECRET).getBytes(StandardCharsets.UTF_8));
        HttpResponse<String> response = browser.postForm(base() + "/oauth2/token", form, basic);
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        return JSON.readTree(response.body());
    }

    private static JWTClaimsSet claims(JsonNode tokens) throws Exception {
        return SignedJWT.parse(tokens.get("access_token").asText()).getJWTClaimsSet();
    }
}
