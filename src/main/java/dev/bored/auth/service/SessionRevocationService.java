package dev.bored.auth.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.UUID;

/**
 * Ends every token session an account has: its authorizations are deleted, so no refresh token works any more, and each
 * session id goes on the denylist, so access tokens already issued are refused by the resource servers within about
 * half a minute. These are the same two steps taken when a refresh-token replay reveals theft.
 * <p>
 * Used when a password is reset. The sessions are found with a read-only query on the authorization table (the
 * authorization service has no lookup by user) and removed through the authorization service itself.
 * </p>
 *
 * @author Bored Software Developer
 * @since 2026-12-25
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SessionRevocationService {

    private final JdbcTemplate jdbc;
    private final OAuth2AuthorizationService authorizations;
    private final RevocationService revocations;

    /** @return how many sessions were ended */
    public int revokeAllFor(UUID accountId) {
        List<String> authorizationIds = jdbc.queryForList(
                "select id from oauth2_authorization where principal_name = ?", String.class, accountId.toString());
        for (String id : authorizationIds) {
            OAuth2Authorization authorization = authorizations.findById(id);
            if (authorization != null) {
                authorizations.remove(authorization);
            }
            revocations.revokeSession(id);
        }
        log.info("Ended {} token sessions of account {}", authorizationIds.size(), accountId);
        return authorizationIds.size();
    }
}
