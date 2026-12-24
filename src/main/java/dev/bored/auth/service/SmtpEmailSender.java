package dev.bored.auth.service;

import dev.bored.auth.config.AuthProperties;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Component;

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
        AuthProperties.Mail mail = properties.mail();
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(mail.fromName() + " <" + mail.from() + ">");
        message.setTo(email);
        message.setSubject("Verify your email address");
        message.setText("""
                Hi,

                Please confirm your email address to finish setting up your account:

                %s

                The link works once and expires in %d hours. If you did not create an account, you can ignore this email.
                """.formatted(verificationLink, properties.accounts().verificationTtl().toHours()));
        mailSender.send(message);
    }
}
