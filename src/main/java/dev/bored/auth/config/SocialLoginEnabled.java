package dev.bored.auth.config;

import dev.bored.common.util.StringUtils;
import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.env.Environment;
import org.springframework.core.type.AnnotatedTypeMetadata;

/**
 * True when at least one provider has both a client id and a secret. Without that, none of the sign-in beans exist
 * and the endpoints are simply absent: a half-configured provider must not leave a broken button behind.
 * (A property condition cannot express this: a variable that is set to an empty string still counts as "set".)
 *
 * @author Bored Software Developer
 * @since 2026-12-25
 */
class SocialLoginEnabled implements Condition {

    @Override
    public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
        Environment environment = context.getEnvironment();
        return configured(environment, "google") || configured(environment, "github");
    }

    private static boolean configured(Environment environment, String provider) {
        String prefix = "bored.auth.social." + provider + ".";
        return StringUtils.isNotBlank(environment.getProperty(prefix + "client-id"))
                && StringUtils.isNotBlank(environment.getProperty(prefix + "client-secret"));
    }
}
