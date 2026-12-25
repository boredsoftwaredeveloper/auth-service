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
class PasswordEmailListenerTest {

    private static final String LINK = "https://app.test.example/reset-password?token=abc";

    @Mock
    private EmailSender emailSender;

    private ListAppender<ILoggingEvent> logged(Runnable action) {
        Logger logger = (Logger) LoggerFactory.getLogger(PasswordEmailListener.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            action.run();
        } finally {
            logger.detachAppender(appender);
        }
        return appender;
    }

    @Test
    void handsTheResetLinkToTheSender() {
        new PasswordEmailListener(emailSender).onResetRequested(new PasswordResetEmailRequested("owner@test.example", LINK));

        verify(emailSender).sendPasswordReset("owner@test.example", LINK);
    }

    @Test
    void handsThePasswordChangedNoticeToTheSender() {
        new PasswordEmailListener(emailSender).onPasswordChanged(new PasswordChangedEmailRequested("owner@test.example"));

        verify(emailSender).sendPasswordChanged("owner@test.example");
    }

    @Test
    void aFailureSendingTheResetLinkIsLoggedWithoutTheRecipientAndNeverPropagates() {
        doThrow(new IllegalStateException("smtp down")).when(emailSender).sendPasswordReset("owner@test.example", LINK);

        ListAppender<ILoggingEvent> appender = logged(() -> assertThatCode(() -> new PasswordEmailListener(emailSender)
                .onResetRequested(new PasswordResetEmailRequested("owner@test.example", LINK))).doesNotThrowAnyException());

        assertThat(appender.list).singleElement().satisfies(event -> {
            assertThat(event.getFormattedMessage()).contains("IllegalStateException");
            assertThat(event.getFormattedMessage()).doesNotContain("owner@test.example").doesNotContain(LINK);
        });
    }

    @Test
    void aFailureSendingTheNoticeIsLoggedWithoutTheRecipientAndNeverPropagates() {
        doThrow(new IllegalStateException("smtp down")).when(emailSender).sendPasswordChanged("owner@test.example");

        ListAppender<ILoggingEvent> appender = logged(() -> assertThatCode(() -> new PasswordEmailListener(emailSender)
                .onPasswordChanged(new PasswordChangedEmailRequested("owner@test.example"))).doesNotThrowAnyException());

        assertThat(appender.list).singleElement().satisfies(event -> {
            assertThat(event.getFormattedMessage()).contains("IllegalStateException");
            assertThat(event.getFormattedMessage()).doesNotContain("owner@test.example");
        });
    }

    @Test
    void theResetEventKeepsTheLinkOutOfItsStringForm() {
        assertThat(new PasswordResetEmailRequested("owner@test.example", LINK).toString()).doesNotContain("abc");
    }
}
