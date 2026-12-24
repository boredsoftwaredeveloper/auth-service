package dev.bored.auth.security;

import dev.bored.auth.config.AuthProperties;
import dev.bored.auth.domain.ConsumedRefreshToken;
import dev.bored.auth.repository.ConsumedRefreshTokenRepository;
import dev.bored.auth.service.RevocationService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.Nullable;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/**
 * Wraps the JDBC authorization store to detect refresh-token reuse (OAuth 2.0 Security BCP, refresh token rotation).
 * <p>
 * Every refresh rotates the token: the store saves the same authorization with a new refresh token. When that happens
 * the SHA-256 of the old token is recorded. If a rotated-out token is presented later, either a thief or the real
 * client is replaying it. Within {@code refreshGrace} it is treated as a harmless race (two requests refreshing at the
 * same moment) and simply refused; after that the authorization is deleted and its session denylisted, so neither the
 * thief nor the owner can refresh again and any access token of the session is refused by the resource servers.
 * </p>
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
@Slf4j
public class ReuseDetectingAuthorizationService implements OAuth2AuthorizationService {

    private final OAuth2AuthorizationService delegate;
    private final ConsumedRefreshTokenRepository consumed;
    private final RevocationService revocations;
    private final AuthProperties properties;
    private final Clock clock;

    public ReuseDetectingAuthorizationService(OAuth2AuthorizationService delegate, ConsumedRefreshTokenRepository consumed,
                                              RevocationService revocations, AuthProperties properties, Clock clock) {
        this.delegate = delegate;
        this.consumed = consumed;
        this.revocations = revocations;
        this.properties = properties;
        this.clock = clock;
    }

    @Override
    public void save(OAuth2Authorization authorization) {
        OAuth2Authorization previous = delegate.findById(authorization.getId());
        delegate.save(authorization);
        String oldValue = refreshValue(previous);
        if (oldValue != null && !oldValue.equals(refreshValue(authorization))) {
            consumed.save(new ConsumedRefreshToken(Tokens.sha256Hex(oldValue), authorization.getId(), clock.instant()));
        }
    }

    @Override
    public void remove(OAuth2Authorization authorization) {
        delegate.remove(authorization);
    }

    @Override
    @Nullable
    public OAuth2Authorization findById(String id) {
        return delegate.findById(id);
    }

    @Override
    @Nullable
    public OAuth2Authorization findByToken(String token, @Nullable OAuth2TokenType tokenType) {
        OAuth2Authorization found = delegate.findByToken(token, tokenType);
        if (found != null || !isRefreshLookup(tokenType)) {
            return found;
        }
        consumed.findById(Tokens.sha256Hex(token)).ifPresent(this::handleReplay);
        return null;
    }

    private void handleReplay(ConsumedRefreshToken replayed) {
        Duration age = Duration.between(replayed.getConsumedAt(), clock.instant());
        if (age.compareTo(properties.tokens().refreshGrace()) <= 0) {
            log.info("Refresh token reused {} ms after rotation; treated as a concurrent refresh", age.toMillis());
            return;
        }
        String authorizationId = replayed.getAuthorizationId();
        log.warn("Rotated-out refresh token replayed {} s after rotation; revoking authorization {}", age.toSeconds(), authorizationId);
        OAuth2Authorization authorization = delegate.findById(authorizationId);
        if (authorization != null) {
            delegate.remove(authorization);
        }
        revocations.revokeSession(authorizationId);
    }

    private static boolean isRefreshLookup(@Nullable OAuth2TokenType tokenType) {
        return tokenType == null || OAuth2TokenType.REFRESH_TOKEN.equals(tokenType);
    }

    @Nullable
    private static String refreshValue(@Nullable OAuth2Authorization authorization) {
        if (authorization == null) {
            return null;
        }
        OAuth2Authorization.Token<OAuth2RefreshToken> refresh = authorization.getRefreshToken();
        return refresh == null ? null : tokenValue(refresh.getToken());
    }

    private static String tokenValue(OAuth2Token token) {
        return token.getTokenValue();
    }
}
