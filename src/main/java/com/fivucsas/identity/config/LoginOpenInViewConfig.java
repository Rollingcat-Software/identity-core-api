package com.fivucsas.identity.config;

import jakarta.persistence.EntityManagerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Configuration;
import org.springframework.lang.NonNull;
import org.springframework.orm.jpa.support.OpenEntityManagerInViewInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Open-in-view for every request except the login entry points (identity-core-api #285).
 *
 * <p>With open-in-view the request-bound EntityManager keeps the first JDBC
 * connection it touches until the response is written. The login splits its work
 * into short transactions and runs audit writes and biometric calls between them;
 * with a request-bound EntityManager it would still hold its first connection
 * during all of that and need a second one, which starved the Hikari pool at about
 * 20 concurrent logins. The same holds for the identifier-first begin and pre-flight
 * and for each MFA step. {@code spring.jpa.open-in-view} is therefore off, and this
 * class registers Spring's interceptor for all other paths.</p>
 *
 * <p>Why not turn open-in-view off everywhere: {@code TenantFilterAspect} and
 * {@code TenantHibernateAspect} unwrap the shared EntityManager before every
 * repository call to enable the tenant filter. Outside a transaction that only
 * works while open-in-view binds an EntityManager to the request, so repository
 * calls that run outside a transaction on other endpoints would break or lose
 * tenant scoping. The excluded paths keep every repository call inside a transaction.</p>
 */
@Configuration
public class LoginOpenInViewConfig implements WebMvcConfigurer {

    /**
     * Endpoints served by {@code AuthController.login}, {@code loginBegin},
     * {@code loginPreflight} and {@code verifyMfaStep}; must match their mappings.
     */
    static final String[] SHORT_TRANSACTION_LOGIN_PATHS = {
            "/api/v1/auth/login",
            "/api/v1/auth/login/begin",
            "/api/v1/auth/login/preflight",
            "/api/v1/auth/mfa/step",
    };

    // An ObjectProvider so MVC test slices without JPA still start (they have no
    // EntityManagerFactory and need no open-in-view).
    private final ObjectProvider<EntityManagerFactory> entityManagerFactory;

    public LoginOpenInViewConfig(ObjectProvider<EntityManagerFactory> entityManagerFactory) {
        this.entityManagerFactory = entityManagerFactory;
    }

    @Override
    public void addInterceptors(@NonNull InterceptorRegistry registry) {
        EntityManagerFactory factory = entityManagerFactory.getIfUnique();
        if (factory == null) {
            return;
        }
        OpenEntityManagerInViewInterceptor openInView = new OpenEntityManagerInViewInterceptor();
        openInView.setEntityManagerFactory(factory);
        registry.addWebRequestInterceptor(openInView).excludePathPatterns(SHORT_TRANSACTION_LOGIN_PATHS);
    }
}
