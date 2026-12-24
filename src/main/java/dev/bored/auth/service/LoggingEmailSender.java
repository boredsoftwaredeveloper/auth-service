package dev.bored.auth.service;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

/**
 * Placeholder sender: writes the link to the log instead of sending mail. The link is a secret, so this is only
 * acceptable until a mail provider is wired in; the recipient is deliberately not logged.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Slf4j
@Component
public class LoggingEmailSender implements EmailSender {

    @Override
    public void sendVerification(String email, String verificationLink) {
        log.info("Email verification link (no mail provider configured): {}", verificationLink);
    }
}
