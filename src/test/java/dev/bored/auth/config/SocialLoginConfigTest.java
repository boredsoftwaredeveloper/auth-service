package dev.bored.auth.config;

import static org.assertj.core.api.Assertions.assertThat;

import dev.bored.auth.support.TestAuthProperties;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.client.registration.ClientRegistration;

class SocialLoginConfigTest {

    private static final String CALLBACK = "https://auth.test.example/login/oauth2/code/{registrationId}";

    @Configuration
    @Conditional(SocialLoginEnabled.class)
    static class Probe {

        @Bean
        String switchedOn() {
            return "on";
        }
    }

    private final ApplicationContextRunner runner = new ApplicationContextRunner().withUserConfiguration(Probe.class);

    private static AuthProperties.Social social(String googleId, String googleSecret, String githubId, String githubSecret) {
        return new AuthProperties.Social(new AuthProperties.Provider(googleId, googleSecret),
                new AuthProperties.Provider(githubId, githubSecret));
    }

    @Test
    void bothProvidersAreRegisteredWithTheirCredentialsScopesAndTheIssuerAsCallbackBase() {
        List<ClientRegistration> registrations = SocialLoginConfig.registrations(
                TestAuthProperties.create(social("g-id", "g-secret", "h-id", "h-secret")));

        assertThat(registrations).extracting(ClientRegistration::getRegistrationId).containsExactly("google", "github");
        ClientRegistration google = registrations.get(0);
        assertThat(google.getClientId()).isEqualTo("g-id");
        assertThat(google.getClientSecret()).isEqualTo("g-secret");
        assertThat(google.getRedirectUri()).isEqualTo(CALLBACK);
        assertThat(google.getScopes()).containsExactlyInAnyOrder("openid", "email", "profile");
        ClientRegistration github = registrations.get(1);
        assertThat(github.getClientId()).isEqualTo("h-id");
        assertThat(github.getClientSecret()).isEqualTo("h-secret");
        assertThat(github.getRedirectUri()).isEqualTo(CALLBACK);
        assertThat(github.getScopes()).containsExactlyInAnyOrder("read:user", "user:email");
    }

    @Test
    void aProviderWithoutBothHalvesOfItsCredentialsIsNotRegistered() {
        List<ClientRegistration> registrations = SocialLoginConfig.registrations(
                TestAuthProperties.create(social("g-id", null, "h-id", "h-secret")));

        assertThat(registrations).extracting(ClientRegistration::getRegistrationId).containsExactly("github");
    }

    @Test
    void nothingIsSwitchedOnWithoutCredentials() {
        runner.run(context -> assertThat(context).doesNotHaveBean("switchedOn"));
    }

    @Test
    void halfACredentialOrABlankOneDoesNotSwitchItOn() {
        runner.withPropertyValues("bored.auth.social.google.client-id=id")
                .run(context -> assertThat(context).doesNotHaveBean("switchedOn"));
        // An environment variable that exists but is empty still counts as set to a property condition; this must not.
        runner.withPropertyValues("bored.auth.social.github.client-id=id", "bored.auth.social.github.client-secret=")
                .run(context -> assertThat(context).doesNotHaveBean("switchedOn"));
    }

    @Test
    void eitherProvidersFullCredentialsSwitchItOn() {
        runner.withPropertyValues("bored.auth.social.google.client-id=id", "bored.auth.social.google.client-secret=secret")
                .run(context -> assertThat(context).hasBean("switchedOn"));
        runner.withPropertyValues("bored.auth.social.github.client-id=id", "bored.auth.social.github.client-secret=secret")
                .run(context -> assertThat(context).hasBean("switchedOn"));
    }
}
