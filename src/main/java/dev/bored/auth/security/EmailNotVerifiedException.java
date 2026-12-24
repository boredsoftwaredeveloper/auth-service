package dev.bored.auth.security;

import org.springframework.security.authentication.AccountStatusException;

/**
 * Thrown after a correct password when the account's email address has not been verified yet. Raised only once the
 * password has matched, so the "verify your email" answer cannot be used to find out which addresses are registered.
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
public class EmailNotVerifiedException extends AccountStatusException {

    public EmailNotVerifiedException() {
        super("Email address not verified");
    }
}
