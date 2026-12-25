package dev.bored.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;

import dev.bored.auth.support.TestAuthProperties;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;

@ExtendWith(MockitoExtension.class)
class SmtpEmailSenderTest {

    @Mock
    private JavaMailSender mailSender;

    private SimpleMailMessage sent() {
        ArgumentCaptor<SimpleMailMessage> message = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mailSender).send(message.capture());
        return message.getValue();
    }

    @Test
    void sendsAPlainTextMessageFromTheConfiguredSenderWithTheLink() {
        new SmtpEmailSender(mailSender, TestAuthProperties.create())
                .sendVerification("owner@test.example", "https://app.test.example/verify-email?token=abc");

        SimpleMailMessage message = sent();
        assertThat(message.getFrom()).isEqualTo("Bored Test <no-reply@test.example>");
        assertThat(message.getTo()).containsExactly("owner@test.example");
        assertThat(message.getSubject()).isEqualTo("Verify your email address");
        assertThat(message.getText()).contains("https://app.test.example/verify-email?token=abc")
                .contains("expires in 24 hours");
    }

    @Test
    void theResetMessageCarriesTheLinkAndSaysItWorksOnce() {
        new SmtpEmailSender(mailSender, TestAuthProperties.create())
                .sendPasswordReset("owner@test.example", "https://app.test.example/reset-password?token=abc");

        SimpleMailMessage message = sent();
        assertThat(message.getFrom()).isEqualTo("Bored Test <no-reply@test.example>");
        assertThat(message.getTo()).containsExactly("owner@test.example");
        assertThat(message.getSubject()).isEqualTo("Reset your password");
        assertThat(message.getText()).contains("https://app.test.example/reset-password?token=abc")
                .contains("works once and expires in 24 hours").contains("ignore this email");
    }

    @ParameterizedTest
    @CsvSource({"PT24H,24 hours", "PT1H,1 hour", "PT90M,1 hour", "PT30M,30 minutes", "PT1M,1 minute"})
    void theResetLifetimeIsSpelledOutInTheMessage(Duration ttl, String wording) {
        new SmtpEmailSender(mailSender, TestAuthProperties.withResetTtl(ttl))
                .sendPasswordReset("owner@test.example", "https://app.test.example/reset-password?token=abc");

        assertThat(sent().getText()).contains("expires in " + wording + ".");
    }

    @Test
    void theChangedNoticeTellsTheOwnerWhereToResetAgainIfItWasNotThem() {
        new SmtpEmailSender(mailSender, TestAuthProperties.create()).sendPasswordChanged("owner@test.example");

        SimpleMailMessage message = sent();
        assertThat(message.getTo()).containsExactly("owner@test.example");
        assertThat(message.getSubject()).isEqualTo("Your password was changed");
        assertThat(message.getText()).contains("just changed").contains("https://app.test.example/forgot-password");
    }
}
