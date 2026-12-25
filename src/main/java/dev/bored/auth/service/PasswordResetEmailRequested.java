package dev.bored.auth.service;

/**
 * Published when a password reset link has to be delivered. Like the verification email it is sent after the
 * transaction commits and off the request thread, so mail latency cannot tell an address with an account from one without.
 *
 * @param email     the recipient
 * @param resetLink the one-time link; a secret, so it is kept out of {@link #toString()}
 * @author Bored Software Developer
 * @since 2026-12-25
 */
public record PasswordResetEmailRequested(String email, String resetLink) {

    @Override
    public String toString() {
        return "PasswordResetEmailRequested[link=<redacted>]";
    }
}
