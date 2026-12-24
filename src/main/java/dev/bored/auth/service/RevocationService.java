package dev.bored.auth.service;

import dev.bored.auth.config.AuthProperties;
import dev.bored.auth.domain.RevokedSession;
import dev.bored.auth.repository.RevokedSessionRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Instant;
import java.util.List;

/**
 * The denylist of sessions whose access tokens must be refused before they expire. A session is identified by the
 * {@code sid} claim; entries live only as long as the session's last access token could still be valid.
 * <p>
 * Called when a refresh-token replay reveals theft; logout, account disabling and role changes will use the same entry
 * point. Resource servers read {@link #activeSessionIds()} through the public {@code /api/revoked-sessions} endpoint.
 * </p>
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class RevocationService {

    private final RevokedSessionRepository revoked;
    private final AuthProperties properties;
    private final Clock clock;

    /** Denies every access token that carries this {@code sid}. Revoking an already revoked session changes nothing. */
    public void revokeSession(String sid) {
        if (revoked.existsById(sid)) {
            return;
        }
        Instant now = clock.instant();
        revoked.save(new RevokedSession(sid, now, now.plus(properties.tokens().revokedSessionTtl())));
        log.info("Session {} revoked", sid);
    }

    /** Session ids that are still denied. They are random identifiers and say nothing about who the session belonged to. */
    public List<String> activeSessionIds() {
        return revoked.findByExpiresAtAfter(clock.instant()).stream().map(RevokedSession::getSid).sorted().toList();
    }
}
