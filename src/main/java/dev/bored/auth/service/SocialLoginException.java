package dev.bored.auth.service;

import lombok.Getter;

/**
 * A provider sign-in that must not go ahead. The reason is for logs and tests only: the person is always shown the
 * same generic message, so the response never tells anyone which accounts exist or why one was refused.
 *
 * @author Bored Software Developer
 * @since 2026-12-25
 */
@Getter
public class SocialLoginException extends RuntimeException {

    /** Why the sign-in was refused. */
    public enum Reason {
        /** The provider gave no address, or did not verify it. */
        EMAIL_NOT_VERIFIED,
        /** The matching account is disabled or locked. */
        ACCOUNT_UNAVAILABLE,
        /** The provider's answer was missing something we need. */
        INVALID_PROFILE
    }

    private final Reason reason;

    public SocialLoginException(Reason reason) {
        super("Social sign-in refused: " + reason);
        this.reason = reason;
    }
}
