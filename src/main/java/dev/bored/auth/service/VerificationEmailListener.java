package dev.bored.auth.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

/**
 * Sends verification emails once the registration (or resend) has committed, off the request thread. A delivery
 * failure is logged and never reaches the caller; the user can ask for the link again.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class VerificationEmailListener {

    private final EmailSender emailSender;

    @Async
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onVerificationRequested(VerificationEmailRequested event) {
        try {
            emailSender.sendVerification(event.email(), event.verificationLink());
        } catch (RuntimeException e) {
            log.warn("Could not send a verification email: {}", e.getClass().getSimpleName());
        }
    }
}
