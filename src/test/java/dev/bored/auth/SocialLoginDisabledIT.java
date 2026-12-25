package dev.bored.auth;

import static dev.bored.auth.support.TestBrowser.location;
import static org.assertj.core.api.Assertions.assertThat;

import dev.bored.auth.support.AbstractIntegrationTest;
import dev.bored.auth.support.TestBrowser;
import java.net.http.HttpResponse;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * Until a provider has a client id and secret, Google and GitHub sign-in does not exist: no button works, no callback
 * is served, and nothing leaves for a provider. Runs in the shared test context, which has no provider configured.
 */
class SocialLoginDisabledIT extends AbstractIntegrationTest {

    @LocalServerPort
    private int port;

    @ParameterizedTest
    @ValueSource(strings = {"/oauth2/authorization/google", "/oauth2/authorization/github", "/login/oauth2/code/github?code=a&state=b"})
    void withoutProviderCredentialsTheSocialEndpointsOnlySendTheBrowserToTheLoginPage(String path) throws Exception {
        HttpResponse<String> response = new TestBrowser().get("http://localhost:" + port + path);

        assertThat(response.statusCode()).isEqualTo(302);
        assertThat(location(response)).isEqualTo(FRONTEND_URL + "/login");
    }
}
