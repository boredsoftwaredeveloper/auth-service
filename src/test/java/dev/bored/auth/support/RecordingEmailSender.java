package dev.bored.auth.support;

import dev.bored.auth.service.EmailSender;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Captures the emails instead of sending them, so tests can complete the email flows: verification links, password
 * reset links, and the "password changed" notices.
 */
public class RecordingEmailSender implements EmailSender {

    public record Sent(String email, String link) {
    }

    private final List<Sent> sent = new ArrayList<>();
    private final List<Sent> resets = new ArrayList<>();
    private final List<String> passwordChanged = new ArrayList<>();

    @Override
    public synchronized void sendVerification(String email, String verificationLink) {
        sent.add(new Sent(email, verificationLink));
    }

    @Override
    public synchronized void sendPasswordReset(String email, String resetLink) {
        resets.add(new Sent(email, resetLink));
    }

    @Override
    public synchronized void sendPasswordChanged(String email) {
        passwordChanged.add(email);
    }

    public synchronized List<Sent> sentTo(String email) {
        return sent.stream().filter(message -> message.email().equals(email)).toList();
    }

    public synchronized Optional<String> lastLinkFor(String email) {
        List<Sent> messages = sentTo(email);
        return messages.isEmpty() ? Optional.empty() : Optional.of(messages.get(messages.size() - 1).link());
    }

    public synchronized List<Sent> resetsTo(String email) {
        return resets.stream().filter(message -> message.email().equals(email)).toList();
    }

    public synchronized Optional<String> lastResetLinkFor(String email) {
        List<Sent> messages = resetsTo(email);
        return messages.isEmpty() ? Optional.empty() : Optional.of(messages.get(messages.size() - 1).link());
    }

    public synchronized long passwordChangedNoticesTo(String email) {
        return passwordChanged.stream().filter(email::equals).count();
    }

    /** The raw token is the query value of the link. */
    public static String tokenOf(String link) {
        return link.substring(link.indexOf("token=") + "token=".length());
    }
}
