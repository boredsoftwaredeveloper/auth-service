package dev.bored.auth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.config.oauth2.client.CommonOAuth2Provider;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

class GitHubEmailOAuth2UserServiceTest {

    private static final String EMAILS_URI = "https://api.test.example/user/emails";

    private final RestClient.Builder builder = RestClient.builder();
    private final MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();

    /** What GitHub's /user endpoint gives: a numeric id, and a public email that may be unverified. */
    private final OAuth2UserService<OAuth2UserRequest, OAuth2User> profile = request -> new DefaultOAuth2User(
            List.of(new SimpleGrantedAuthority("OAUTH2_USER")),
            Map.of("id", 4242, "login", "octo", "email", "public@test.example"), "id");

    private final GitHubEmailOAuth2UserService service = new GitHubEmailOAuth2UserService(profile, builder.build(), EMAILS_URI);

    private static OAuth2UserRequest request() {
        return new OAuth2UserRequest(CommonOAuth2Provider.GITHUB.getBuilder("github").clientId("id").clientSecret("secret").build(),
                new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "gho_token", Instant.now(), Instant.now().plusSeconds(60)));
    }

    @Test
    void usesThePrimaryVerifiedAddressAndKeepsTheRestOfTheProfile() {
        server.expect(requestTo(EMAILS_URI)).andExpect(method(HttpMethod.GET))
                .andExpect(header("Authorization", "Bearer gho_token"))
                .andExpect(header("Accept", "application/vnd.github+json"))
                .andRespond(withSuccess("""
                        [{"email":"other@test.example","primary":false,"verified":true,"visibility":null},
                         {"email":"octo@test.example","primary":true,"verified":true,"visibility":"private"}]
                        """, MediaType.APPLICATION_JSON));

        OAuth2User user = service.loadUser(request());

        assertThat(user.<String>getAttribute("email")).isEqualTo("octo@test.example");
        assertThat(user.<Boolean>getAttribute("email_verified")).isTrue();
        assertThat(user.<String>getAttribute("login")).isEqualTo("octo");
        assertThat(user.getName()).isEqualTo("4242");
        assertThat(user.getAuthorities()).extracting("authority").containsExactly("OAUTH2_USER");
        server.verify();
    }

    @Test
    void aPrimaryAddressThatGitHubDidNotVerifyIsNotUsedAndThePublicProfileEmailIsDropped() {
        server.expect(requestTo(EMAILS_URI)).andRespond(withSuccess("""
                [{"email":"octo@test.example","primary":true,"verified":false},
                 {"email":"other@test.example","primary":false,"verified":true}]
                """, MediaType.APPLICATION_JSON));

        OAuth2User user = service.loadUser(request());

        assertThat(user.<Boolean>getAttribute("email_verified")).isFalse();
        assertThat(user.getAttributes()).doesNotContainKey("email");
    }

    @Test
    void noAddressesAtAllMeansNothingIsVerified() {
        server.expect(requestTo(EMAILS_URI)).andRespond(withSuccess("[]", MediaType.APPLICATION_JSON));

        OAuth2User user = service.loadUser(request());

        assertThat(user.<Boolean>getAttribute("email_verified")).isFalse();
        assertThat(user.getAttributes()).doesNotContainKey("email");
    }

    @Test
    void anEmptyBodyIsTreatedAsNoAddresses() {
        server.expect(requestTo(EMAILS_URI)).andRespond(withSuccess());

        assertThat(service.loadUser(request()).<Boolean>getAttribute("email_verified")).isFalse();
    }

    @Test
    void aFailingEmailsEndpointFailsTheSignInInsteadOfSigningInUnverified() {
        server.expect(requestTo(EMAILS_URI)).andRespond(withServerError());

        assertThatThrownBy(() -> service.loadUser(request()))
                .isInstanceOf(OAuth2AuthenticationException.class)
                .hasMessageContaining("GitHub email");
    }
}
