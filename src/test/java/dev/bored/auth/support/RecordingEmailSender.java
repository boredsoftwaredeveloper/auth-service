package dev.bored.auth.support;

import dev.bored.auth.service.EmailSender;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Captures verification links instead of sending them, so tests can complete the email flow.
 */
public class RecordingEmailSender implements EmailSender {

    public record Sent(String email, String link) {
    }

    private final List<Sent> sent = new ArrayList<>();

    @Override
    public synchronized void sendVerification(String email, String verificationLink) {
        sent.add(new Sent(email, verificationLink));
    }

    public synchronized List<Sent> sentTo(String email) {
        return sent.stream().filter(message -> message.email().equals(email)).toList();
    }

    public synchronized Optional<String> lastLinkFor(String email) {
        List<Sent> messages = sentTo(email);
        return messages.isEmpty() ? Optional.empty() : Optional.of(messages.get(messages.size() - 1).link());
    }

    /** The raw token is the query value of the verification link. */
    public static String tokenOf(String link) {
        return link.substring(link.indexOf("token=") + "token=".length());
    }
}
