package dev.bored.auth.service;

import dev.bored.auth.config.AuthProperties;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * Sends account emails through Spring's {@link JavaMailSender}, configured for Brevo's SMTP relay
 * ({@code spring.mail.*}). Active when {@code bored.auth.mail.enabled=true}; the sender address must belong to a
 * domain authenticated in Brevo.
 *
 * @author Bored Software Developer
 * @since 2026-12-24
 */
@Component
@ConditionalOnProperty(name = "bored.auth.mail.enabled", havingValue = "true")
@RequiredArgsConstructor
public class SmtpEmailSender implements EmailSender {

    private final JavaMailSender mailSender;
    private final AuthProperties properties;

    @Override
    public void sendVerification(String email, String verificationLink) {
        send(email, "Verify your email address", """
                Hi,

                Please confirm your email address to finish setting up your account:

                %s

                The link works once and expires in %d hours. If you did not create an account, you can ignore this email.
                """.formatted(verificationLink, properties.accounts().verificationTtl().toHours()));
    }

    @Override
    public void sendPasswordReset(String email, String resetLink) {
        send(email, "Reset your password", """
                Hi,

                Someone asked to reset the password for your account. To choose a new one, open:

                %s

                The link works once and expires in %s. If it was not you, ignore this email: your password stays as it is.
                """.formatted(resetLink, describe(properties.accounts().resetTtl())));
    }

    @Override
    public void sendPasswordChanged(String email) {
        send(email, "Your password was changed", """
                Hi,

                The password for your account was just changed, and every signed-in device was signed out.

                If that was you, nothing more is needed. If it was not, reset the password again right away:

                %s/forgot-password
                """.formatted(properties.frontendUrl()));
    }

    private void send(String to, String subject, String text) {
        AuthProperties.Mail mail = properties.mail();
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(mail.fromName() + " <" + mail.from() + ">");
        message.setTo(to);
        message.setSubject(subject);
        message.setText(text);
        mailSender.send(message);
    }

    private static String describe(Duration ttl) {
        long hours = ttl.toHours();
        if (hours >= 1) {
            return hours == 1 ? "1 hour" : hours + " hours";
        }
        long minutes = ttl.toMinutes();
        return minutes == 1 ? "1 minute" : minutes + " minutes";
    }
}
