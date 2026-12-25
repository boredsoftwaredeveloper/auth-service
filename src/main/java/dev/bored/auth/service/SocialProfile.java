package dev.bored.auth.service;

import dev.bored.auth.domain.SocialProvider;

/**
 * What a provider told us about the person signing in.
 *
 * @param provider      which provider vouched for the person
 * @param subject       the provider's own stable id for them (never the email)
 * @param email         the address the provider reported; may be absent
 * @param emailVerified whether the provider itself verified that address
 *
 * @author Bored Software Developer
 * @since 2026-12-25
 */
public record SocialProfile(SocialProvider provider, String subject, String email, boolean emailVerified) {
}
