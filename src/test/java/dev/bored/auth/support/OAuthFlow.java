package dev.bored.auth.support;

import static dev.bored.auth.support.TestBrowser.encode;
import static dev.bored.auth.support.TestBrowser.location;
import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import java.util.stream.Collectors;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * One browser's authorization-code sign-in against the running auth server, step by step: ask to authorize, post the
 * login form with the CSRF value the server set, follow the redirect to the code, and exchange it. Steps return the
 * responses so a test can check each hop, or stop after any of them.
 */
public final class OAuthFlow {

    private static final ObjectMapper JSON = new ObjectMapper();

    private final TestBrowser browser;
    private final String base;
    private final String verifier;

    public OAuthFlow(TestBrowser browser, String base) {
        this.browser = browser;
        this.base = base;
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        this.verifier = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** The first hop of the gateway's flow: the auth server answers an anonymous browser with the login page. */
    public HttpResponse<String> authorize() throws IOException, InterruptedException {
        return browser.get(authorizeUrl());
    }

    /** The Angular login form's post. Call {@link #authorize()} first: that is what sets the CSRF cookie. */
    public HttpResponse<String> signIn(String email, String password) throws IOException, InterruptedException {
        String csrf = browser.cookie("__Host-XSRF-TOKEN");
        return browser.postForm(base + "/login", "username=" + encode(email) + "&password=" + encode(password)
                + "&_csrf=" + encode(csrf));
    }

    /** Authorize, sign in, follow the redirect, and return the authorization code. */
    public String signInForCode(String email, String password) throws IOException, InterruptedException {
        HttpResponse<String> toLogin = authorize();
        assertThat(location(toLogin)).isEqualTo(AbstractIntegrationTest.FRONTEND_URL + "/login");
        HttpResponse<String> login = signIn(email, password);
        assertThat(location(login)).startsWith(base + "/oauth2/authorize");
        return codeFrom(browser.get(location(login)));
    }

    /** The code in the redirect an authorize request ends with. */
    public static String codeFrom(HttpResponse<String> authorized) {
        String redirect = location(authorized);
        assertThat(redirect).startsWith(AbstractIntegrationTest.REDIRECT_URI + "?");
        return UriComponentsBuilder.fromUriString(redirect).build().getQueryParams().getFirst("code");
    }

    public JsonNode tokensFor(String code) throws IOException, InterruptedException {
        return exchange("authorization_code", Map.of("code", code, "redirect_uri", AbstractIntegrationTest.REDIRECT_URI,
                "code_verifier", verifier));
    }

    public JsonNode exchange(String grantType, Map<String, String> params) throws IOException, InterruptedException {
        HttpResponse<String> response = tokenRequest(grantType, params);
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        return JSON.readTree(response.body());
    }

    public HttpResponse<String> tokenRequest(String grantType, Map<String, String> params) throws IOException, InterruptedException {
        String form = "grant_type=" + grantType + params.entrySet().stream()
                .map(entry -> "&" + entry.getKey() + "=" + encode(entry.getValue())).collect(Collectors.joining());
        String basic = "Basic " + Base64.getEncoder().encodeToString(
                (AbstractIntegrationTest.CLIENT_ID + ":" + AbstractIntegrationTest.CLIENT_SECRET).getBytes(StandardCharsets.UTF_8));
        return browser.postForm(base + "/oauth2/token", form, basic);
    }

    private String authorizeUrl() {
        return base + "/oauth2/authorize?response_type=code&client_id=" + AbstractIntegrationTest.CLIENT_ID + "&scope="
                + encode("openid profile email") + "&state=state-123&redirect_uri=" + encode(AbstractIntegrationTest.REDIRECT_URI)
                + "&code_challenge=" + challenge() + "&code_challenge_method=S256";
    }

    private String challenge() {
        try {
            return Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
