package dev.bored.auth.web;

import dev.bored.auth.dto.RevokedSessionsResponse;
import dev.bored.auth.service.RevocationService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;

/**
 * Lets resource servers refuse access tokens of revoked sessions before the tokens expire. The list is short (only
 * sessions revoked within the access-token lifetime) and may be cached for a few seconds.
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
@RestController
@RequestMapping("/api")
@RequiredArgsConstructor
public class RevokedSessionsController {

    private final RevocationService revocations;

    @GetMapping("/revoked-sessions")
    public ResponseEntity<RevokedSessionsResponse> revokedSessions() {
        return ResponseEntity.ok().cacheControl(CacheControl.maxAge(Duration.ofSeconds(5)).cachePublic())
                .body(new RevokedSessionsResponse(revocations.activeSessionIds()));
    }
}
