package dev.bored.auth.service;

import dev.bored.auth.repository.UserAccountRepository;
import dev.bored.auth.repository.UserAccountRepository.PasswordEpoch;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/**
 * When each account's password last changed, for the sign-in session check that runs on every authenticated request to
 * the auth server. Looked-up values are kept for a short time, so the check costs a database read at most once per
 * account per {@link #TTL} per instance instead of one per request (a read crosses to the database region). A reset
 * evicts the value on the instance that handled it; another instance notices within {@link #TTL}.
 *
 * @author Bored Software Developer
 * @since 2026-12-25
 */
@Component
@RequiredArgsConstructor
public class PasswordEpochs {

    /** How long a looked-up value is trusted. */
    public static final Duration TTL = Duration.ofSeconds(30);

    private static final int MAX_ENTRIES = 1_000;

    private record Entry(Optional<Instant> changedAt, Instant loadedAt) {
    }

    private final UserAccountRepository accounts;
    private final Clock clock;
    private final ConcurrentMap<UUID, Entry> cache = new ConcurrentHashMap<>();

    /** @return when the password last changed through a reset, or empty if it never did (or the account is gone) */
    public Optional<Instant> passwordChangedAt(UUID accountId) {
        Instant now = clock.instant();
        Entry entry = cache.get(accountId);
        if (entry == null || entry.loadedAt().plus(TTL).isBefore(now)) {
            Optional<Instant> loaded = accounts.findPasswordEpochById(accountId).map(PasswordEpoch::getPasswordChangedAt);
            if (cache.size() >= MAX_ENTRIES) {
                cache.clear();
            }
            entry = new Entry(loaded, now);
            cache.put(accountId, entry);
        }
        return entry.changedAt();
    }

    public void evict(UUID accountId) {
        cache.remove(accountId);
    }

    /**
     * Stores a value the caller has just read with the account, so the first request after a sign-in does not read it
     * again: the sign-in already loaded the account.
     */
    public void remember(UUID accountId, Instant changedAt) {
        cache.put(accountId, new Entry(Optional.ofNullable(changedAt), clock.instant()));
    }
}
