package dev.bored.auth.security;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

class ClientIpTest {

    private static MockHttpServletRequest requestWith(String forwardedFor) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("10.0.0.9");
        if (forwardedFor != null) {
            request.addHeader("X-Forwarded-For", forwardedFor);
        }
        return request;
    }

    @Test
    void theAddressTheFrontEndAppendedIsTheLastEntryNotWhatTheClientClaimed() {
        assertThat(ClientIp.resolve(requestWith("6.6.6.6, 203.0.113.7"), 1)).isEqualTo("203.0.113.7");
        assertThat(ClientIp.resolve(requestWith("203.0.113.7"), 1)).isEqualTo("203.0.113.7");
    }

    @Test
    void moreTrustedHopsCountFurtherLeft() {
        assertThat(ClientIp.resolve(requestWith("6.6.6.6, 203.0.113.7, 130.211.0.1"), 2)).isEqualTo("203.0.113.7");
    }

    @Test
    void aHeaderShorterThanTheTrustedChainIsNotTrusted() {
        assertThat(ClientIp.resolve(requestWith("203.0.113.7"), 2)).isEqualTo(ClientIp.UNKNOWN);
        assertThat(ClientIp.resolve(requestWith(", "), 1)).isEqualTo(ClientIp.UNKNOWN);
    }

    @Test
    void withoutTheHeaderTheConnectionAddressIsUsed() {
        assertThat(ClientIp.resolve(requestWith(null), 1)).isEqualTo("10.0.0.9");
        assertThat(ClientIp.resolve(requestWith("  "), 1)).isEqualTo("10.0.0.9");
    }

    @Test
    void anAddressRecordedBeforeSpringStrippedTheHeaderIsPreferred() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("6.6.6.6");
        request.setAttribute(ClientIp.RAW_FORWARDED_FOR_ATTRIBUTE, "6.6.6.6, 203.0.113.7");

        assertThat(ClientIp.resolve(request, 1)).isEqualTo("203.0.113.7");
    }

    @Test
    void anAtLeastOneHopIsAlwaysAssumed() {
        assertThat(ClientIp.resolve(requestWith("6.6.6.6, 203.0.113.7"), 0)).isEqualTo("203.0.113.7");
    }
}
