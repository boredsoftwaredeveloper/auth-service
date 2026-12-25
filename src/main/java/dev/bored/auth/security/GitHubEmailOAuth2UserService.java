package dev.bored.auth.security;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import org.springframework.http.HttpHeaders;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Adds the one thing GitHub's user endpoint does not reliably give: a <em>verified</em> email address. The profile's
 * {@code email} is whatever the person chose to make public (often empty) and says nothing about verification, so the
 * primary address is read from {@code /user/emails} and used only when GitHub marks it verified. The result carries
 * {@code email} and {@code email_verified} attributes in the same shape an OpenID provider would, so one mapper
 * handles both providers.
 *
 * @author Bored Software Developer
 * @since 2026-12-25
 */
public class GitHubEmailOAuth2UserService implements OAuth2UserService<OAuth2UserRequest, OAuth2User> {

    public static final String EMAIL_ATTRIBUTE = "email";
    public static final String EMAIL_VERIFIED_ATTRIBUTE = "email_verified";

    private static final String EMAILS_UNAVAILABLE = "github_emails_unavailable";

    @JsonIgnoreProperties(ignoreUnknown = true)
    record GitHubEmail(String email, boolean primary, boolean verified) {
    }

    private final OAuth2UserService<OAuth2UserRequest, OAuth2User> delegate;
    private final RestClient rest;
    private final String emailsUri;

    public GitHubEmailOAuth2UserService(OAuth2UserService<OAuth2UserRequest, OAuth2User> delegate, RestClient rest,
                                        String emailsUri) {
        this.delegate = delegate;
        this.rest = rest;
        this.emailsUri = emailsUri;
    }

    @Override
    public OAuth2User loadUser(OAuth2UserRequest request) throws OAuth2AuthenticationException {
        OAuth2User user = delegate.loadUser(request);
        Optional<GitHubEmail> primary = emails(request.getAccessToken().getTokenValue()).stream()
                .filter(email -> email.primary() && email.verified())
                .findFirst();
        Map<String, Object> attributes = new LinkedHashMap<>(user.getAttributes());
        // The profile's own email is whatever the person made public and may be unverified: never leave it behind.
        primary.ifPresentOrElse(email -> attributes.put(EMAIL_ATTRIBUTE, email.email()), () -> attributes.remove(EMAIL_ATTRIBUTE));
        attributes.put(EMAIL_VERIFIED_ATTRIBUTE, primary.isPresent());
        String nameAttribute = request.getClientRegistration().getProviderDetails().getUserInfoEndpoint()
                .getUserNameAttributeName();
        return new DefaultOAuth2User(user.getAuthorities(), attributes, nameAttribute);
    }

    private List<GitHubEmail> emails(String accessToken) {
        try {
            GitHubEmail[] body = rest.get().uri(emailsUri)
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken)
                    .header(HttpHeaders.ACCEPT, "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28")
                    .retrieve()
                    .body(GitHubEmail[].class);
            return body == null ? List.of() : List.of(body);
        } catch (RestClientException e) {
            throw new OAuth2AuthenticationException(new OAuth2Error(EMAILS_UNAVAILABLE),
                    "Could not read the GitHub email addresses", e);
        }
    }
}
