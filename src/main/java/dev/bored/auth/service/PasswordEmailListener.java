package dev.bored.auth.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

/**
 * Sends the password reset emails once the request that caused them has committed, off the request thread. A delivery
 * failure is logged and never reaches the caller (which would reveal whether the address has an account); the user
 * can ask for the link again.
 *
 * @author Bored Software Developer
 * @since 2026-12-25
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class PasswordEmailListener {

    private final EmailSender emailSender;

    @Async
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onResetRequested(PasswordResetEmailRequested event) {
        try {
            emailSender.sendPasswordReset(event.email(), event.resetLink());
        } catch (RuntimeException e) {
            log.warn("Could not send a password reset email: {}", e.getClass().getSimpleName());
        }
    }

    @Async
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onPasswordChanged(PasswordChangedEmailRequested event) {
        try {
            emailSender.sendPasswordChanged(event.email());
        } catch (RuntimeException e) {
            log.warn("Could not send a password changed email: {}", e.getClass().getSimpleName());
        }
    }
}
