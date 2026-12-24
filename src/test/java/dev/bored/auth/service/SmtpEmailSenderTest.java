package dev.bored.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;

import dev.bored.auth.support.TestAuthProperties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;

@ExtendWith(MockitoExtension.class)
class SmtpEmailSenderTest {

    @Mock
    private JavaMailSender mailSender;

    @Test
    void sendsAPlainTextMessageFromTheConfiguredSenderWithTheLink() {
        new SmtpEmailSender(mailSender, TestAuthProperties.create())
                .sendVerification("owner@test.example", "https://app.test.example/verify-email?token=abc");

        ArgumentCaptor<SimpleMailMessage> message = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mailSender).send(message.capture());
        assertThat(message.getValue().getFrom()).isEqualTo("Bored Test <no-reply@test.example>");
        assertThat(message.getValue().getTo()).containsExactly("owner@test.example");
        assertThat(message.getValue().getSubject()).isEqualTo("Verify your email address");
        assertThat(message.getValue().getText()).contains("https://app.test.example/verify-email?token=abc")
                .contains("expires in 24 hours");
    }
}
