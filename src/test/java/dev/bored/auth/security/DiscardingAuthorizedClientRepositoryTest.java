package dev.bored.auth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.config.oauth2.client.CommonOAuth2Provider;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.core.OAuth2AccessToken;

class DiscardingAuthorizedClientRepositoryTest {

    private final DiscardingAuthorizedClientRepository repository = new DiscardingAuthorizedClientRepository();
    private final MockHttpServletRequest request = new MockHttpServletRequest();
    private final MockHttpServletResponse response = new MockHttpServletResponse();
    private final Authentication principal = new TestingAuthenticationToken("someone", "n/a");

    @Test
    void aSavedClientIsNotKeptSoTheProvidersTokenIsGoneOnceTheSignInIsDone() {
        OAuth2AuthorizedClient client = new OAuth2AuthorizedClient(
                CommonOAuth2Provider.GITHUB.getBuilder("github").clientId("id").clientSecret("secret").build(), "someone",
                new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "gho_token", Instant.now(), Instant.now().plusSeconds(60)));

        repository.saveAuthorizedClient(client, principal, request, response);

        assertThat(repository.<OAuth2AuthorizedClient>loadAuthorizedClient("github", principal, request)).isNull();
    }

    @Test
    void removingAClientThatWasNeverKeptIsHarmless() {
        assertThatCode(() -> repository.removeAuthorizedClient("github", principal, request, response)).doesNotThrowAnyException();
    }
}
