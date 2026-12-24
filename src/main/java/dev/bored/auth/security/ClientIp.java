package dev.bored.auth.security;

import dev.bored.common.util.StringUtils;
import jakarta.servlet.http.HttpServletRequest;

/**
 * Finds the address of the caller behind the Cloud Run front end. The front end appends the address it saw to
 * {@code X-Forwarded-For}, so anything the client itself sent sits to the left of it: the address is counted from
 * the right, skipping only the proxies we trust ({@code trustedHops}, 1 on Cloud Run). If the header is shorter than
 * that, it did not come through our proxy and no address is trusted.
 * <p>
 * Spring's forwarded-header filter strips the header and derives the remote address from its first (client
 * controlled) entry, so the raw value is read from the request attribute that {@code ForwardedHeaderConfig} stores
 * before that happens.
 * </p>
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
public final class ClientIp {

    /** Request attribute holding the untouched {@code X-Forwarded-For} header. */
    public static final String RAW_FORWARDED_FOR_ATTRIBUTE = ClientIp.class.getName() + ".RAW_FORWARDED_FOR";

    /** Shared key for callers whose address cannot be trusted, so they all share one (strict) budget. */
    static final String UNKNOWN = "unknown";

    private ClientIp() {
    }

    public static String resolve(HttpServletRequest request, int trustedHops) {
        String header = request.getAttribute(RAW_FORWARDED_FOR_ATTRIBUTE) instanceof String raw
                ? raw : request.getHeader("X-Forwarded-For");
        if (StringUtils.isBlank(header)) {
            String remote = request.getRemoteAddr();
            return StringUtils.isBlank(remote) ? UNKNOWN : remote;
        }
        String[] hops = header.split(",");
        int index = hops.length - Math.max(trustedHops, 1);
        if (index < 0) {
            return UNKNOWN;
        }
        String address = hops[index].trim();
        return address.isEmpty() ? UNKNOWN : address;
    }
}
