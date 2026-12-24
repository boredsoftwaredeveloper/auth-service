package dev.bored.auth.config;

import dev.bored.auth.security.ClientIp;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.web.filter.ForwardedHeaderFilter;

import java.io.IOException;

/**
 * Replaces Spring Boot's own {@link ForwardedHeaderFilter} registration (same position, same dispatcher types) with
 * one that first remembers the raw {@code X-Forwarded-For} header. Spring's filter removes that header and sets the
 * remote address from its <em>first</em> entry, which is the one the client controls; the rate limiter needs the
 * entry the Cloud Run front end appended at the end (see {@link ClientIp}).
 *
 * @author Bored Software Developer
 * @since 2026-12-26
 */
@Configuration
@ConditionalOnProperty(name = "server.forward-headers-strategy", havingValue = "framework")
public class ForwardedHeaderConfig {

    @Bean
    public FilterRegistrationBean<ForwardedHeaderFilter> forwardedHeaderFilter() {
        FilterRegistrationBean<ForwardedHeaderFilter> registration = new FilterRegistrationBean<>(new RecordingForwardedHeaderFilter());
        registration.setDispatcherTypes(DispatcherType.REQUEST, DispatcherType.ASYNC, DispatcherType.ERROR);
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
        return registration;
    }

    static final class RecordingForwardedHeaderFilter extends ForwardedHeaderFilter {

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            String raw = request.getHeader("X-Forwarded-For");
            if (raw != null) {
                request.setAttribute(ClientIp.RAW_FORWARDED_FOR_ATTRIBUTE, raw);
            }
            super.doFilterInternal(request, response, chain);
        }
    }
}
