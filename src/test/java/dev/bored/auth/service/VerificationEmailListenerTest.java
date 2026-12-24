package dev.bored.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.slf4j.LoggerFactory;

@ExtendWith(MockitoExtension.class)
class VerificationEmailListenerTest {

    @Mock
    private EmailSender emailSender;

    @Test
    void handsTheLinkToTheSender() {
        new VerificationEmailListener(emailSender)
                .onVerificationRequested(new VerificationEmailRequested("owner@test.example", "https://app.test.example/verify-email?token=abc"));

        verify(emailSender).sendVerification("owner@test.example", "https://app.test.example/verify-email?token=abc");
    }

    @Test
    void aDeliveryFailureIsLoggedWithoutTheRecipientAndNeverPropagates() {
        doThrow(new IllegalStateException("smtp down")).when(emailSender).sendVerification("owner@test.example", "link");
        Logger logger = (Logger) LoggerFactory.getLogger(VerificationEmailListener.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            assertThatCode(() -> new VerificationEmailListener(emailSender)
                    .onVerificationRequested(new VerificationEmailRequested("owner@test.example", "link"))).doesNotThrowAnyException();
        } finally {
            logger.detachAppender(appender);
        }

        assertThat(appender.list).singleElement().satisfies(event -> {
            assertThat(event.getFormattedMessage()).contains("IllegalStateException");
            assertThat(event.getFormattedMessage()).doesNotContain("owner@test.example");
        });
    }

    @Test
    void theEventKeepsTheLinkOutOfItsStringForm() {
        assertThat(new VerificationEmailRequested("owner@test.example", "https://app.test.example/verify-email?token=secret").toString())
                .doesNotContain("secret");
    }
}
