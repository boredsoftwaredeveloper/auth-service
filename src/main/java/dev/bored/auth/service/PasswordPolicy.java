package dev.bored.auth.service;

import dev.bored.common.exception.GenericException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.password.CompromisedPasswordChecker;
import org.springframework.stereotype.Service;

/**
 * Rules for new passwords: 12 to 128 characters (length over composition rules, per NIST SP 800-63B) and not in a
 * known breach. The breach check sends only a 5-character hash prefix to Have I Been Pwned; if that service is
 * unreachable the password is accepted and a warning is logged, so an outage never blocks sign-up.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class PasswordPolicy {

    static final int MIN_LENGTH = 12;
    static final int MAX_LENGTH = 128;

    private final CompromisedPasswordChecker compromisedPasswordChecker;

    public void check(String password) {
        if (password == null || password.length() < MIN_LENGTH || password.length() > MAX_LENGTH) {
            throw new GenericException("Password must be between " + MIN_LENGTH + " and " + MAX_LENGTH + " characters",
                    HttpStatus.BAD_REQUEST);
        }
        if (isCompromised(password)) {
            throw new GenericException("This password has appeared in a data breach; please choose a different one",
                    HttpStatus.BAD_REQUEST);
        }
    }

    private boolean isCompromised(String password) {
        try {
            return compromisedPasswordChecker.check(password).isCompromised();
        } catch (RuntimeException e) {
            log.warn("Breached-password check unavailable, accepting the password: {}", e.getClass().getSimpleName());
            return false;
        }
    }
}
