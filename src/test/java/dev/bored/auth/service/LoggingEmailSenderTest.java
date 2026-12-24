package dev.bored.auth.service;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

class LoggingEmailSenderTest {

    @Test
    void logsTheLinkButNotTheRecipient() {
        Logger logger = (Logger) LoggerFactory.getLogger(LoggingEmailSender.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            new LoggingEmailSender().sendVerification("owner@test.example", "https://app.test.example/verify-email?token=abc");
        } finally {
            logger.detachAppender(appender);
        }

        assertThat(appender.list).singleElement().satisfies(event -> {
            assertThat(event.getFormattedMessage()).contains("https://app.test.example/verify-email?token=abc");
            assertThat(event.getFormattedMessage()).doesNotContain("owner@test.example");
        });
    }
}
