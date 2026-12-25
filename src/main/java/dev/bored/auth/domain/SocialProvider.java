package dev.bored.auth.domain;

import java.util.Arrays;
import java.util.Optional;

/**
 * An external identity provider a person can sign in with. {@link #id()} is the OAuth2 client registration id, the
 * value stored in {@code federated_identity.provider} and the last segment of the sign-in URL.
 *
 * @author Bored Software Developer
 * @since 2026-12-25
 */
public enum SocialProvider {

    GOOGLE("google"),
    GITHUB("github");

    private final String id;

    SocialProvider(String id) {
        this.id = id;
    }

    public String id() {
        return id;
    }

    public static Optional<SocialProvider> fromRegistrationId(String registrationId) {
        return Arrays.stream(values()).filter(provider -> provider.id.equals(registrationId)).findFirst();
    }
}
