package dev.bored.auth.service;

/**
 * Published when a verification link has to be delivered. Delivery happens after the transaction commits and off
 * the request thread, so sending mail never slows the response (which would reveal whether an address is new).
 *
 * @param email            the recipient
 * @param verificationLink the one-time link; a secret, so it is kept out of {@link #toString()}
 * @author Bored Software Developer
 * @since 2026-12-24
 */
public record VerificationEmailRequested(String email, String verificationLink) {

    @Override
    public String toString() {
        return "VerificationEmailRequested[link=<redacted>]";
    }
}
