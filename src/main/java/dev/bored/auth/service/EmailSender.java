package dev.bored.auth.service;

/**
 * Delivers account emails. A real provider is chosen later; until then {@link LoggingEmailSender} is the only
 * implementation.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
public interface EmailSender {

    /**
     * @param email            the recipient
     * @param verificationLink the one-time link the user must open to verify the address
     */
    void sendVerification(String email, String verificationLink);
}
