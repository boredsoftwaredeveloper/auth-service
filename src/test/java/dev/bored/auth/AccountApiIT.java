package dev.bored.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.bored.auth.domain.Role;
import dev.bored.auth.domain.UserAccount;
import dev.bored.auth.repository.CredentialRepository;
import dev.bored.auth.repository.UserAccountRepository;
import dev.bored.auth.support.AbstractIntegrationTest;
import dev.bored.auth.support.RecordingEmailSender;
import dev.bored.auth.support.TestcontainersConfig;
import jakarta.servlet.http.Cookie;
import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * The JSON API the Angular app uses for sign-up and email verification, exercised through the full security chain
 * (CSRF cookie + header, CORS) on a real database.
 */
class AccountApiIT extends AbstractIntegrationTest {

    private static final String PASSWORD = "S3cret-passw0rd!";

    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private UserAccountRepository accounts;
    @Autowired
    private CredentialRepository credentials;
    @Autowired
    private RecordingEmailSender emails;

    private static String newEmail() {
        return UUID.randomUUID() + "@test.example";
    }

    /** What the Angular app sends: the token from GET /api/csrf in the X-XSRF-TOKEN header, the cookie attached by the browser. */
    private static MockHttpServletRequestBuilder json(MockHttpServletRequestBuilder request, String body) {
        return request.cookie(new Cookie("__Host-XSRF-TOKEN", "csrf-value")).header("X-XSRF-TOKEN", "csrf-value")
                .contentType(MediaType.APPLICATION_JSON).content(body);
    }

    private void register(String email, String password) throws Exception {
        mockMvc.perform(json(post("/api/register"), "{\"email\":\"" + email + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isAccepted());
    }

    /** Emails are sent asynchronously after the commit, so tests wait for the link to arrive. */
    private String awaitLink(String email) {
        await().atMost(Duration.ofSeconds(10)).until(() -> emails.lastLinkFor(email).isPresent());
        return emails.lastLinkFor(email).orElseThrow();
    }

    private void assertNoFurtherEmail(String email, int expectedTotal) {
        await().during(Duration.ofMillis(500)).atMost(Duration.ofSeconds(5))
                .untilAsserted(() -> assertThat(emails.sentTo(email)).hasSize(expectedTotal));
    }

    @Test
    void csrfEndpointReturnsTheTokenAndSetsTheHttpOnlyCookie() throws Exception {
        var result = mockMvc.perform(get("/api/csrf")).andExpect(status().isOk())
                .andExpect(jsonPath("$.headerName").value("X-XSRF-TOKEN"))
                .andExpect(jsonPath("$.parameterName").value("_csrf"))
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andReturn();
        Cookie cookie = result.getResponse().getCookie("__Host-XSRF-TOKEN");

        assertThat(cookie).isNotNull();
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.getDomain()).isNull();
    }

    @Test
    void registrationCreatesAnUnverifiedUserWithAnArgon2PasswordAndSendsTheLink() throws Exception {
        String email = newEmail();

        register(email.toUpperCase(), PASSWORD);

        UserAccount account = accounts.findByEmail(email).orElseThrow();
        assertThat(account.getRoles()).containsExactly(Role.USER);
        assertThat(account.getEmailVerifiedAt()).isNull();
        assertThat(credentials.findById(account.getId()).orElseThrow().getPasswordHash()).startsWith("{argon2@SpringSecurity_v5_8}");
        assertThat(awaitLink(email)).startsWith(FRONTEND_URL + "/verify-email?token=");
    }

    @Test
    void theEmailLinkVerifiesTheAddressOnceOnly() throws Exception {
        String email = newEmail();
        register(email, PASSWORD);
        String token = RecordingEmailSender.tokenOf(awaitLink(email));

        mockMvc.perform(json(post("/api/verify-email"), "{\"token\":\"" + token + "\"}")).andExpect(status().isNoContent());

        assertThat(accounts.findByEmail(email).orElseThrow().getEmailVerifiedAt()).isNotNull();
        mockMvc.perform(json(post("/api/verify-email"), "{\"token\":\"" + token + "\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("This verification link is invalid or has expired"));
    }

    @Test
    void registeringAVerifiedAddressLooksTheSameAndChangesNothing() throws Exception {
        String email = newEmail();
        register(email, PASSWORD);
        String token = RecordingEmailSender.tokenOf(awaitLink(email));
        mockMvc.perform(json(post("/api/verify-email"), "{\"token\":\"" + token + "\"}")).andExpect(status().isNoContent());
        UserAccount first = accounts.findByEmail(email).orElseThrow();
        String hashBefore = credentials.findById(first.getId()).orElseThrow().getPasswordHash();

        register(email, "Another-passw0rd!!");

        assertNoFurtherEmail(email, 1);
        assertThat(credentials.findById(first.getId()).orElseThrow().getPasswordHash()).isEqualTo(hashBefore);
        assertThat(accounts.findByEmail(email).orElseThrow().getId()).isEqualTo(first.getId());
    }

    @Test
    void registeringAnUnverifiedAddressAgainReplacesThePasswordAndTheLink() throws Exception {
        String email = newEmail();
        register(email, PASSWORD);
        String oldToken = RecordingEmailSender.tokenOf(awaitLink(email));
        UserAccount first = accounts.findByEmail(email).orElseThrow();
        String hashBefore = credentials.findById(first.getId()).orElseThrow().getPasswordHash();

        register(email, "Another-passw0rd!!");

        await().atMost(Duration.ofSeconds(10)).until(() -> emails.sentTo(email).size() == 2);
        String newToken = RecordingEmailSender.tokenOf(emails.lastLinkFor(email).orElseThrow());
        assertThat(credentials.findById(first.getId()).orElseThrow().getPasswordHash()).isNotEqualTo(hashBefore);
        assertThat(accounts.findByEmail(email).orElseThrow().getId()).isEqualTo(first.getId());
        mockMvc.perform(json(post("/api/verify-email"), "{\"token\":\"" + oldToken + "\"}")).andExpect(status().isBadRequest());
        mockMvc.perform(json(post("/api/verify-email"), "{\"token\":\"" + newToken + "\"}")).andExpect(status().isNoContent());
    }

    @Test
    void resendReplacesTheLinkAndOnlyTheNewOneWorks() throws Exception {
        String email = newEmail();
        register(email, PASSWORD);
        String oldToken = RecordingEmailSender.tokenOf(awaitLink(email));

        mockMvc.perform(json(post("/api/verify-email/resend"), "{\"email\":\"" + email + "\"}")).andExpect(status().isAccepted());
        await().atMost(Duration.ofSeconds(10)).until(() -> emails.sentTo(email).size() == 2);
        String newToken = RecordingEmailSender.tokenOf(emails.lastLinkFor(email).orElseThrow());

        assertThat(newToken).isNotEqualTo(oldToken);
        mockMvc.perform(json(post("/api/verify-email"), "{\"token\":\"" + oldToken + "\"}")).andExpect(status().isBadRequest());
        mockMvc.perform(json(post("/api/verify-email"), "{\"token\":\"" + newToken + "\"}")).andExpect(status().isNoContent());
    }

    @Test
    void resendForAnUnknownAddressIsSilent() throws Exception {
        String email = newEmail();

        mockMvc.perform(json(post("/api/verify-email/resend"), "{\"email\":\"" + email + "\"}")).andExpect(status().isAccepted());

        assertNoFurtherEmail(email, 0);
    }

    @Test
    void shortAndBreachedPasswordsAreRejectedWithAMessage() throws Exception {
        mockMvc.perform(json(post("/api/register"), "{\"email\":\"" + newEmail() + "\",\"password\":\"too-short\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Password must be between 12 and 128 characters"));
        mockMvc.perform(json(post("/api/register"), "{\"email\":\"" + newEmail() + "\",\"password\":\"" + TestcontainersConfig.BREACHED_PASSWORD + "\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("This password has appeared in a data breach; please choose a different one"));
    }

    @Test
    void invalidInputGetsFieldLevelErrorsAndMalformedJsonGetsA400() throws Exception {
        mockMvc.perform(json(post("/api/register"), "{\"email\":\"not-an-email\",\"password\":\"" + PASSWORD + "\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fields.email").exists());
        mockMvc.perform(json(post("/api/register"), "{not json"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Malformed request body"));
    }

    @Test
    void aStateChangingCallWithoutTheCsrfHeaderIsRejected() throws Exception {
        String email = newEmail();

        int status = mockMvc.perform(post("/api/register").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"" + PASSWORD + "\"}"))
                .andReturn().getResponse().getStatus();

        assertThat(status).isEqualTo(403);
        assertThat(accounts.findByEmail(email)).isEmpty();
    }

    @Test
    void theAngularOriginMayCallTheApiWithCredentials() throws Exception {
        mockMvc.perform(options("/api/register")
                        .header("Origin", "https://boredsoftwaredeveloper.xyz")
                        .header("Access-Control-Request-Method", "POST")
                        .header("Access-Control-Request-Headers", "content-type,x-xsrf-token"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", "https://boredsoftwaredeveloper.xyz"))
                .andExpect(header().string("Access-Control-Allow-Credentials", "true"));
    }

    @Test
    void anUnknownOriginIsRefused() throws Exception {
        mockMvc.perform(options("/api/register")
                        .header("Origin", "https://evil.example")
                        .header("Access-Control-Request-Method", "POST"))
                .andExpect(status().isForbidden());
    }
}
