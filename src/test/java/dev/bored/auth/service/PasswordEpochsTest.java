package dev.bored.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import dev.bored.auth.repository.UserAccountRepository;
import dev.bored.auth.repository.UserAccountRepository.PasswordEpoch;
import dev.bored.auth.support.MovableClock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class PasswordEpochsTest {

    private static final Instant RESET = Instant.parse("2026-12-26T09:00:00Z");

    private final UUID accountId = UUID.randomUUID();
    private final MovableClock clock = new MovableClock();

    @Mock
    private UserAccountRepository accounts;

    private PasswordEpochs epochs;

    @BeforeEach
    void setUp() {
        epochs = new PasswordEpochs(accounts, clock);
    }

    private static Optional<PasswordEpoch> changedAt(Instant instant) {
        return Optional.of(() -> instant);
    }

    @Test
    void aLookedUpValueIsReusedForTheCacheLifetimeAndThenReadAgain() {
        when(accounts.findPasswordEpochById(accountId)).thenReturn(changedAt(RESET));

        assertThat(epochs.passwordChangedAt(accountId)).contains(RESET);
        clock.advance(PasswordEpochs.TTL.minusSeconds(1));
        assertThat(epochs.passwordChangedAt(accountId)).contains(RESET);
        verify(accounts, times(1)).findPasswordEpochById(accountId);

        clock.advance(Duration.ofSeconds(2));
        assertThat(epochs.passwordChangedAt(accountId)).contains(RESET);
        verify(accounts, times(2)).findPasswordEpochById(accountId);
    }

    @Test
    void anAccountThatNeverResetIsRememberedToo() {
        when(accounts.findPasswordEpochById(accountId)).thenReturn(changedAt(null));

        assertThat(epochs.passwordChangedAt(accountId)).isEmpty();
        assertThat(epochs.passwordChangedAt(accountId)).isEmpty();

        verify(accounts, times(1)).findPasswordEpochById(accountId);
    }

    @Test
    void anAccountThatIsGoneHasNoEpoch() {
        when(accounts.findPasswordEpochById(accountId)).thenReturn(Optional.empty());

        assertThat(epochs.passwordChangedAt(accountId)).isEmpty();
    }

    @Test
    void aValueRememberedAtSignInIsUsedWithoutReadingTheDatabaseUntilItExpires() {
        epochs.remember(accountId, RESET);

        assertThat(epochs.passwordChangedAt(accountId)).contains(RESET);
        verify(accounts, never()).findPasswordEpochById(accountId);

        clock.advance(PasswordEpochs.TTL.plusSeconds(1));
        when(accounts.findPasswordEpochById(accountId)).thenReturn(changedAt(null));
        assertThat(epochs.passwordChangedAt(accountId)).isEmpty();
    }

    @Test
    void evictingForcesTheNextLookupToReadTheDatabase() {
        when(accounts.findPasswordEpochById(accountId)).thenReturn(changedAt(null), changedAt(RESET));
        assertThat(epochs.passwordChangedAt(accountId)).isEmpty();

        epochs.evict(accountId);

        assertThat(epochs.passwordChangedAt(accountId)).contains(RESET);
    }

    @Test
    void theCacheIsBoundedSoItCannotGrowForever() {
        when(accounts.findPasswordEpochById(any(UUID.class))).thenReturn(changedAt(null));
        epochs.passwordChangedAt(accountId);
        for (int i = 0; i < 1_000; i++) {
            epochs.passwordChangedAt(UUID.randomUUID());
        }

        // The cache filled up and was emptied, so the first account has to be read again.
        epochs.passwordChangedAt(accountId);
        verify(accounts, times(2)).findPasswordEpochById(accountId);
    }
}
