package dev.bored.auth;

import static dev.bored.auth.support.TestBrowser.location;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jwt.SignedJWT;
import dev.bored.auth.domain.AccountStatus;
import dev.bored.auth.domain.Credential;
import dev.bored.auth.domain.Role;
import dev.bored.auth.domain.UserAccount;
import dev.bored.auth.repository.CredentialRepository;
import dev.bored.auth.repository.UserAccountRepository;
import dev.bored.auth.support.AbstractIntegrationTest;
import dev.bored.auth.support.OAuthFlow;
import dev.bored.auth.support.RecordingEmailSender;
import dev.bored.auth.support.TestBrowser;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Forgotten passwords over real HTTP: the email link, the reset, and what it ends. The checks that need a real browser
 * session (a login cookie from before the reset, a sign-in that straddles it) use the same scripted browser and
 * authorization-code flow as the sign-in tests.
 */
class PasswordResetFlowIT extends AbstractIntegrationTest {

    private static final String OLD_PASSWORD = "0ld-S3cret-passw0rd!";
    private static final String NEW_PASSWORD = "N3w-S3cret-passw0rd!";
    private static final String INVALID_LINK = "This reset link is invalid or has expired";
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
    private RecordingEmailSender emails;

    private String base() {
        return "http://localhost:" + port;
    }

    private UserAccount seed(Instant verifiedAt, AccountStatus status, boolean withPassword) {
        UserAccount account = new UserAccount(UUID.randomUUID() + "@test.example", Set.of(Role.USER));
        account.setEmailVerifiedAt(verifiedAt);
        account.setStatus(status);
        account = accounts.save(account);
        if (withPassword) {
            credentials.save(new Credential(account.getId(), passwordEncoder.encode(OLD_PASSWORD)));
        }
        return account;
    }

    private UserAccount seedActive() {
        return seed(Instant.now(), AccountStatus.ACTIVE, true);
    }

    /** What the Angular app does: the token from GET /api/csrf goes in the header, the matching cookie rides along. */
    private HttpResponse<String> post(TestBrowser browser, String path, String json) throws Exception {
        String token = JSON.readTree(browser.getJson(base() + "/api/csrf").body()).get("token").asText();
        return browser.postJson(base() + path, json, Map.of("X-XSRF-TOKEN", token));
    }

    private HttpResponse<String> forgot(TestBrowser browser, String email) throws Exception {
        return post(browser, "/api/forgot-password", "{\"email\":\"" + email + "\"}");
    }

    private HttpResponse<String> reset(TestBrowser browser, String token, String password) throws Exception {
        return post(browser, "/api/reset-password", "{\"token\":\"" + token + "\",\"password\":\"" + password + "\"}");
    }

    /** Emails go out asynchronously after the commit, so the test waits for the link. */
    private String awaitResetToken(String email, int nth) {
        await().atMost(Duration.ofSeconds(10)).until(() -> emails.resetsTo(email).size() >= nth);
        return RecordingEmailSender.tokenOf(emails.resetsTo(email).get(nth - 1).link());
    }

    private String awaitResetToken(String email) {
        return awaitResetToken(email, 1);
    }

    private void resetViaEmail(UserAccount account, String password) throws Exception {
        TestBrowser visitor = new TestBrowser();
        int alreadySent = emails.resetsTo(account.getEmail()).size();
        assertThat(forgot(visitor, account.getEmail()).statusCode()).isEqualTo(202);
        assertThat(reset(visitor, awaitResetToken(account.getEmail(), alreadySent + 1), password).statusCode()).isEqualTo(204);
    }

    private static String message(HttpResponse<String> response) throws Exception {
        return JSON.readTree(response.body()).get("message").asText();
    }

    @Test
    void aForgottenPasswordIsResetThroughTheEmailedLinkAndOnlyTheNewPasswordSignsIn() throws Exception {
        UserAccount account = seedActive();
        TestBrowser visitor = new TestBrowser();

        assertThat(forgot(visitor, account.getEmail()).statusCode()).isEqualTo(202);
        String token = awaitResetToken(account.getEmail());
        assertThat(emails.lastResetLinkFor(account.getEmail())).hasValueSatisfying(
                found -> assertThat(found).startsWith(FRONTEND_URL + "/reset-password?token="));
        assertThat(reset(visitor, token, NEW_PASSWORD).statusCode()).isEqualTo(204);

        OAuthFlow withOld = new OAuthFlow(new TestBrowser(), base());
        withOld.authorize();
        assertThat(location(withOld.signIn(account.getEmail(), OLD_PASSWORD))).startsWith(FRONTEND_URL + "/login?error");
        assertThat(new OAuthFlow(new TestBrowser(), base()).signInForCode(account.getEmail(), NEW_PASSWORD)).isNotBlank();
        await().atMost(Duration.ofSeconds(10)).untilAsserted(
                () -> assertThat(emails.passwordChangedNoticesTo(account.getEmail())).isEqualTo(1));
    }

    @Test
    void aLinkWorksOnlyOnce() throws Exception {
        UserAccount account = seedActive();
        TestBrowser visitor = new TestBrowser();
        forgot(visitor, account.getEmail());
        String token = awaitResetToken(account.getEmail());

        assertThat(reset(visitor, token, NEW_PASSWORD).statusCode()).isEqualTo(204);
        HttpResponse<String> again = reset(visitor, token, "An0ther-S3cret-passw0rd!");

        assertThat(again.statusCode()).isEqualTo(400);
        assertThat(message(again)).isEqualTo(INVALID_LINK);
        assertThat(new OAuthFlow(new TestBrowser(), base()).signInForCode(account.getEmail(), NEW_PASSWORD)).isNotBlank();
    }

    @Test
    void askingAgainReplacesTheEarlierLink() throws Exception {
        UserAccount account = seedActive();
        TestBrowser visitor = new TestBrowser();
        forgot(visitor, account.getEmail());
        String first = awaitResetToken(account.getEmail(), 1);
        forgot(visitor, account.getEmail());
        String second = awaitResetToken(account.getEmail(), 2);

        assertThat(reset(visitor, first, NEW_PASSWORD).statusCode()).isEqualTo(400);
        assertThat(reset(visitor, second, NEW_PASSWORD).statusCode()).isEqualTo(204);
    }

    @Test
    void aPasswordTheRulesRefuseLeavesTheLinkUsable() throws Exception {
        UserAccount account = seedActive();
        TestBrowser visitor = new TestBrowser();
        forgot(visitor, account.getEmail());
        String token = awaitResetToken(account.getEmail());

        HttpResponse<String> weak = reset(visitor, token, "short");

        assertThat(weak.statusCode()).isEqualTo(400);
        assertThat(message(weak)).isNotEqualTo(INVALID_LINK);
        assertThat(reset(visitor, token, NEW_PASSWORD).statusCode()).isEqualTo(204);
    }

    @Test
    void anUnknownAddressAndADisabledAccountAreAnsweredTheSameAndGetNoEmail() throws Exception {
        TestBrowser visitor = new TestBrowser();
        UserAccount disabled = seed(Instant.now(), AccountStatus.DISABLED, true);
        String unknown = UUID.randomUUID() + "@test.example";

        HttpResponse<String> forUnknown = forgot(visitor, unknown);
        HttpResponse<String> forDisabled = forgot(visitor, disabled.getEmail());

        assertThat(forUnknown.statusCode()).isEqualTo(202);
        assertThat(forDisabled.statusCode()).isEqualTo(202);
        assertThat(forDisabled.body()).isEqualTo(forUnknown.body());
        await().during(Duration.ofMillis(500)).atMost(Duration.ofSeconds(5)).untilAsserted(() -> {
            assertThat(emails.resetsTo(unknown)).isEmpty();
            assertThat(emails.resetsTo(disabled.getEmail())).isEmpty();
        });
    }

    @Test
    void theLinkFromAnAccountThatNeverVerifiedItsAddressVerifiesItAndReplacesTheSquattersPassword() throws Exception {
        UserAccount squatted = seed(null, AccountStatus.ACTIVE, true);

        resetViaEmail(squatted, NEW_PASSWORD);

        assertThat(accounts.findById(squatted.getId()).orElseThrow().getEmailVerifiedAt()).isNotNull();
        OAuthFlow squatter = new OAuthFlow(new TestBrowser(), base());
        squatter.authorize();
        assertThat(location(squatter.signIn(squatted.getEmail(), OLD_PASSWORD))).startsWith(FRONTEND_URL + "/login?error");
        assertThat(new OAuthFlow(new TestBrowser(), base()).signInForCode(squatted.getEmail(), NEW_PASSWORD)).isNotBlank();
    }

    @Test
    void anAccountThatSignsInOnlyWithAProviderCanSetItsFirstPassword() throws Exception {
        UserAccount providerOnly = seed(Instant.now(), AccountStatus.ACTIVE, false);

        resetViaEmail(providerOnly, NEW_PASSWORD);

        assertThat(credentials.existsById(providerOnly.getId())).isTrue();
        assertThat(new OAuthFlow(new TestBrowser(), base()).signInForCode(providerOnly.getEmail(), NEW_PASSWORD)).isNotBlank();
    }

    @Test
    void aResetClearsTheLockFromWrongPasswords() throws Exception {
        UserAccount locked = seedActive();
        locked.setFailedLoginCount(3);
        locked.setLockedUntil(Instant.now().plus(Duration.ofHours(1)));
        accounts.save(locked);

        resetViaEmail(locked, NEW_PASSWORD);

        UserAccount after = accounts.findById(locked.getId()).orElseThrow();
        assertThat(after.getFailedLoginCount()).isZero();
        assertThat(after.getLockedUntil()).isNull();
        assertThat(new OAuthFlow(new TestBrowser(), base()).signInForCode(locked.getEmail(), NEW_PASSWORD)).isNotBlank();
    }

    @Test
    void aResetEndsTheTokenSessionsSoTheRefreshTokenDiesAndTheSessionIsDenylisted() throws Exception {
        UserAccount account = seedActive();
        OAuthFlow signedIn = new OAuthFlow(new TestBrowser(), base());
        JsonNode tokens = signedIn.tokensFor(signedIn.signInForCode(account.getEmail(), OLD_PASSWORD));
        String sid = SignedJWT.parse(tokens.get("access_token").asText()).getJWTClaimsSet().getStringClaim("sid");

        resetViaEmail(account, NEW_PASSWORD);

        HttpResponse<String> refresh = signedIn.tokenRequest("refresh_token", Map.of("refresh_token", tokens.get("refresh_token").asText()));
        assertThat(refresh.statusCode()).isEqualTo(400);
        assertThat(JSON.readTree(refresh.body()).get("error").asText()).isEqualTo("invalid_grant");
        JsonNode denied = JSON.readTree(new TestBrowser().getJson(base() + "/api/revoked-sessions").body()).get("sids");
        assertThat(denied).anySatisfy(entry -> assertThat(entry.asText()).isEqualTo(sid));
    }

    @Test
    void aLoginCookieFromBeforeTheResetStopsWorkingAndASignInAfterItDoes() throws Exception {
        UserAccount account = seedActive();
        TestBrowser holder = new TestBrowser();
        OAuthFlow flow = new OAuthFlow(holder, base());
        flow.signInForCode(account.getEmail(), OLD_PASSWORD);
        // Still signed in: the auth server answers an authorize request with a code, no login.
        assertThat(location(flow.authorize())).startsWith(REDIRECT_URI + "?");

        resetViaEmail(account, NEW_PASSWORD);

        assertThat(location(flow.authorize())).as("the old session is no longer trusted").isEqualTo(FRONTEND_URL + "/login");
        HttpResponse<String> login = flow.signIn(account.getEmail(), NEW_PASSWORD);
        assertThat(location(login)).startsWith(base() + "/oauth2/authorize");
        assertThat(OAuthFlow.codeFrom(holder.get(location(login)))).isNotBlank();
    }

    @Test
    void aSessionThatStartedBeforeTheResetButSignedInAfterItIsNotEnded() throws Exception {
        UserAccount account = seedActive();
        TestBrowser browser = new TestBrowser();
        OAuthFlow flow = new OAuthFlow(browser, base());
        assertThat(location(flow.authorize())).isEqualTo(FRONTEND_URL + "/login");

        resetViaEmail(account, NEW_PASSWORD);

        HttpResponse<String> login = flow.signIn(account.getEmail(), NEW_PASSWORD);
        assertThat(location(login)).startsWith(base() + "/oauth2/authorize");
        assertThat(location(browser.get(location(login)))).as("a code, not the login page").startsWith(REDIRECT_URI + "?");
    }
}
