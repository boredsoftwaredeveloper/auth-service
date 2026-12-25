package dev.bored.auth.service;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

class LoggingEmailSenderTest {

    /** What the sender logs while the action runs, with DEBUG switched on. */
    private static List<ILoggingEvent> logged(Runnable action) {
        Logger logger = (Logger) LoggerFactory.getLogger(LoggingEmailSender.class);
        Level previousLevel = logger.getLevel();
        logger.setLevel(Level.DEBUG);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            action.run();
        } finally {
            logger.detachAppender(appender);
            logger.setLevel(previousLevel);
        }
        return appender.list;
    }

    @Test
    void logsTheLinkButNotTheRecipient() {
        List<ILoggingEvent> events = logged(() ->
                new LoggingEmailSender().sendVerification("owner@test.example", "https://app.test.example/verify-email?token=abc"));

        assertThat(events).singleElement().satisfies(event -> {
            assertThat(event.getLevel()).isEqualTo(Level.DEBUG);
            assertThat(event.getFormattedMessage()).contains("https://app.test.example/verify-email?token=abc");
            assertThat(event.getFormattedMessage()).doesNotContain("owner@test.example");
        });
    }

    @Test
    void logsTheResetLinkAtDebugOnlyAndNotTheRecipient() {
        List<ILoggingEvent> events = logged(() ->
                new LoggingEmailSender().sendPasswordReset("owner@test.example", "https://app.test.example/reset-password?token=abc"));

        assertThat(events).singleElement().satisfies(event -> {
            assertThat(event.getLevel()).isEqualTo(Level.DEBUG);
            assertThat(event.getFormattedMessage()).contains("https://app.test.example/reset-password?token=abc");
            assertThat(event.getFormattedMessage()).doesNotContain("owner@test.example");
        });
    }

    @Test
    void logsThatAChangedNoticeWouldHaveGoneOutWithoutTheRecipient() {
        List<ILoggingEvent> events = logged(() -> new LoggingEmailSender().sendPasswordChanged("owner@test.example"));

        assertThat(events).singleElement().satisfies(event -> {
            assertThat(event.getLevel()).isEqualTo(Level.DEBUG);
            assertThat(event.getFormattedMessage()).doesNotContain("owner@test.example");
        });
    }
}
