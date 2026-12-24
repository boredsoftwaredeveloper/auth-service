package dev.bored.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import dev.bored.auth.domain.RevokedSession;
import dev.bored.auth.repository.ConsumedRefreshTokenRepository;
import dev.bored.auth.repository.RevokedSessionRepository;
import dev.bored.auth.support.MovableClock;
import dev.bored.auth.support.TestAuthProperties;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class RevocationServiceTest {

    @Mock
    private RevokedSessionRepository revoked;
    @Mock
    private ConsumedRefreshTokenRepository consumed;

    private final MovableClock clock = new MovableClock();

    @Test
    void revokingStoresTheSessionUntilItsLastAccessTokenHasExpired() {
        when(revoked.existsById("sid-1")).thenReturn(false);

        new RevocationService(revoked, TestAuthProperties.create(), clock).revokeSession("sid-1");

        ArgumentCaptor<RevokedSession> saved = ArgumentCaptor.forClass(RevokedSession.class);
        verify(revoked).save(saved.capture());
        assertThat(saved.getValue().getSid()).isEqualTo("sid-1");
        assertThat(saved.getValue().getRevokedAt()).isEqualTo(clock.instant());
        assertThat(saved.getValue().getExpiresAt()).isEqualTo(clock.instant().plus(Duration.ofMinutes(16)));
    }

    @Test
    void revokingAnAlreadyRevokedSessionChangesNothing() {
        when(revoked.existsById("sid-1")).thenReturn(true);

        new RevocationService(revoked, TestAuthProperties.create(), clock).revokeSession("sid-1");

        verify(revoked, never()).save(any());
    }

    @Test
    void activeSessionIdsAreSortedAndOnlyContainUnexpiredEntries() {
        when(revoked.findByExpiresAtAfter(clock.instant())).thenReturn(List.of(
                new RevokedSession("b", clock.instant(), clock.instant().plusSeconds(60)),
                new RevokedSession("a", clock.instant(), clock.instant().plusSeconds(60))));

        assertThat(new RevocationService(revoked, TestAuthProperties.create(), clock).activeSessionIds()).containsExactly("a", "b");
    }

    @Test
    void theHourlyCleanupDropsOldConsumedHashesAndExpiredDenylistEntries() {
        new TokenBookkeepingCleanup(consumed, revoked, TestAuthProperties.create(), clock).purge();

        verify(consumed).deleteByConsumedAtBefore(clock.instant().minus(Duration.ofDays(31)));
        verify(revoked).deleteByExpiresAtBefore(clock.instant());
    }
}
