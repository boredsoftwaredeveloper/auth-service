package dev.bored.auth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import dev.bored.auth.domain.ConsumedRefreshToken;
import dev.bored.auth.repository.ConsumedRefreshTokenRepository;
import dev.bored.auth.service.RevocationService;
import dev.bored.auth.support.MovableClock;
import dev.bored.auth.support.TestAuthProperties;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

@ExtendWith(MockitoExtension.class)
class ReuseDetectingAuthorizationServiceTest {

    private static final String AUTHORIZATION_ID = "auth-1";

    @Mock
    private OAuth2AuthorizationService delegate;
    @Mock
    private ConsumedRefreshTokenRepository consumed;
    @Mock
    private RevocationService revocations;

    private final MovableClock clock = new MovableClock();
    private ReuseDetectingAuthorizationService service;

    @BeforeEach
    void setUp() {
        service = new ReuseDetectingAuthorizationService(delegate, consumed, revocations, TestAuthProperties.create(), clock);
    }

    private static OAuth2Authorization authorization(String refreshTokenValue) {
        RegisteredClient client = RegisteredClient.withId("client-1").clientId("bored-web")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).redirectUri("https://app.test.example/cb").build();
        OAuth2Authorization.Builder builder = OAuth2Authorization.withRegisteredClient(client).id(AUTHORIZATION_ID)
                .principalName("user-1").authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE);
        if (refreshTokenValue != null) {
            Instant now = Instant.parse("2026-12-26T10:00:00Z");
            builder.refreshToken(new OAuth2RefreshToken(refreshTokenValue, now, now.plus(Duration.ofDays(30))));
        }
        return builder.build();
    }

    @Test
    void rotatingTheRefreshTokenRecordsTheHashOfTheOldOne() {
        when(delegate.findById(AUTHORIZATION_ID)).thenReturn(authorization("old-token"));

        service.save(authorization("new-token"));

        ArgumentCaptor<ConsumedRefreshToken> saved = ArgumentCaptor.forClass(ConsumedRefreshToken.class);
        verify(consumed).save(saved.capture());
        assertThat(saved.getValue().getTokenHash()).isEqualTo(Tokens.sha256Hex("old-token")).isNotEqualTo("old-token");
        assertThat(saved.getValue().getAuthorizationId()).isEqualTo(AUTHORIZATION_ID);
        assertThat(saved.getValue().getConsumedAt()).isEqualTo(clock.instant());
        verify(delegate).save(any());
    }

    @Test
    void savingWithoutRotationOrForANewAuthorizationRecordsNothing() {
        when(delegate.findById(AUTHORIZATION_ID)).thenReturn(authorization("same-token"), (OAuth2Authorization) null);

        service.save(authorization("same-token"));
        service.save(authorization("first-token"));

        verifyNoInteractions(consumed);
    }

    @Test
    void anAuthorizationWithoutARefreshTokenIsSavedPlainly() {
        when(delegate.findById(AUTHORIZATION_ID)).thenReturn(authorization(null));

        service.save(authorization(null));

        verify(delegate).save(any());
        verifyNoInteractions(consumed);
    }

    @Test
    void aTokenTheStoreKnowsIsReturnedWithoutLookingAtTheConsumedList() {
        OAuth2Authorization found = authorization("current");
        when(delegate.findByToken("current", OAuth2TokenType.REFRESH_TOKEN)).thenReturn(found);

        assertThat(service.findByToken("current", OAuth2TokenType.REFRESH_TOKEN)).isSameAs(found);

        verifyNoInteractions(consumed, revocations);
    }

    @Test
    void aReplayInsideTheGraceWindowIsRefusedButDoesNotRevokeAnything() {
        String hash = Tokens.sha256Hex("old-token");
        when(delegate.findByToken("old-token", OAuth2TokenType.REFRESH_TOKEN)).thenReturn(null);
        when(consumed.findById(hash)).thenReturn(Optional.of(new ConsumedRefreshToken(hash, AUTHORIZATION_ID, clock.instant())));
        clock.advance(Duration.ofSeconds(10));

        assertThat(service.findByToken("old-token", OAuth2TokenType.REFRESH_TOKEN)).isNull();

        verifyNoInteractions(revocations);
        verify(delegate, never()).remove(any());
    }

    @Test
    void aReplayAfterTheGraceWindowRemovesTheAuthorizationAndDenylistsTheSession() {
        String hash = Tokens.sha256Hex("old-token");
        OAuth2Authorization live = authorization("new-token");
        when(delegate.findByToken("old-token", OAuth2TokenType.REFRESH_TOKEN)).thenReturn(null);
        when(consumed.findById(hash)).thenReturn(Optional.of(new ConsumedRefreshToken(hash, AUTHORIZATION_ID, clock.instant())));
        when(delegate.findById(AUTHORIZATION_ID)).thenReturn(live);
        clock.advance(Duration.ofSeconds(11));

        assertThat(service.findByToken("old-token", OAuth2TokenType.REFRESH_TOKEN)).isNull();

        verify(delegate).remove(live);
        verify(revocations).revokeSession(AUTHORIZATION_ID);
    }

    @Test
    void aReplayStillDenylistsTheSessionWhenTheAuthorizationIsAlreadyGone() {
        String hash = Tokens.sha256Hex("old-token");
        when(consumed.findById(hash)).thenReturn(Optional.of(new ConsumedRefreshToken(hash, AUTHORIZATION_ID, clock.instant())));
        when(delegate.findByToken("old-token", null)).thenReturn(null);
        when(delegate.findById(AUTHORIZATION_ID)).thenReturn(null);
        clock.advance(Duration.ofMinutes(5));

        assertThat(service.findByToken("old-token", null)).isNull();

        verify(delegate, never()).remove(any());
        verify(revocations).revokeSession(AUTHORIZATION_ID);
    }

    @Test
    void anUnknownTokenIsJustUnknownAndOtherTokenTypesSkipTheReplayCheck() {
        when(delegate.findByToken("nope", OAuth2TokenType.REFRESH_TOKEN)).thenReturn(null);
        when(consumed.findById(Tokens.sha256Hex("nope"))).thenReturn(Optional.empty());
        when(delegate.findByToken("code", OAuth2TokenType.ACCESS_TOKEN)).thenReturn(null);

        assertThat(service.findByToken("nope", OAuth2TokenType.REFRESH_TOKEN)).isNull();
        assertThat(service.findByToken("code", OAuth2TokenType.ACCESS_TOKEN)).isNull();

        verifyNoInteractions(revocations);
    }

    @Test
    void removeAndFindByIdPassThrough() {
        OAuth2Authorization authorization = authorization("t");
        when(delegate.findById(AUTHORIZATION_ID)).thenReturn(authorization);

        assertThat(service.findById(AUTHORIZATION_ID)).isSameAs(authorization);
        service.remove(authorization);

        verify(delegate).remove(authorization);
    }
}
