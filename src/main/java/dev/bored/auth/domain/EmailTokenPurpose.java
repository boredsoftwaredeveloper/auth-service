package dev.bored.auth.domain;

/**
 * What an {@link EmailToken} is allowed to do.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
public enum EmailTokenPurpose {
    VERIFY_EMAIL,
    RESET_PASSWORD
}
