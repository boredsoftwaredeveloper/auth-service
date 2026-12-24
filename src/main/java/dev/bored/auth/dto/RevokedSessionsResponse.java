package dev.bored.auth.dto;

import java.util.List;

/**
 * The denylist resource servers poll. Session ids are random identifiers; the list says nothing about who they
 * belonged to, so it is public and no user detail ever appears in it.
 *
 * @param sids session ids whose access tokens must be refused
 * @author Bored Software Developer
 * @since 2026-12-26
 */
public record RevokedSessionsResponse(List<String> sids) {
}
