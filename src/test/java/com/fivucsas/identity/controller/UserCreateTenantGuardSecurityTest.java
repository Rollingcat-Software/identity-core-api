package com.fivucsas.identity.controller;

import com.fivucsas.identity.application.dto.response.UserResponse;
import com.fivucsas.identity.application.port.input.ChangePasswordUseCase;
import com.fivucsas.identity.application.port.input.ManageUserUseCase;
import com.fivucsas.identity.application.port.output.GuestInvitationRepositoryPort;
import com.fivucsas.identity.application.port.output.UserSettingsRepositoryPort;
import com.fivucsas.identity.application.service.GuestLifecycleService;
import com.fivucsas.identity.entity.Tenant;
import com.fivucsas.identity.entity.User;
import com.fivucsas.identity.entity.UserType;
import com.fivucsas.identity.exception.GlobalExceptionHandler;
import com.fivucsas.identity.infrastructure.multitenancy.TenantFilterBypass;
import com.fivucsas.identity.repository.JpaTenantRepository;
import com.fivucsas.identity.repository.RoleRepository;
import com.fivucsas.identity.repository.UserRepository;
import com.fivucsas.identity.security.RbacAuthorizationService;
import com.fivucsas.identity.security.RbacPermissionEvaluator;
import com.fivucsas.identity.security.TenantScopeResolver;
import com.fivucsas.identity.security.UserSecurityService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.http.MediaType;
import org.springframework.security.access.expression.method.DefaultMethodSecurityExpressionHandler;
import org.springframework.security.access.expression.method.MethodSecurityExpressionHandler;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.junit.jupiter.SpringJUnitConfig;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * {@code POST /api/v1/users} with the REAL method-security wiring (#295 review).
 *
 * <p>A TENANT_ADMIN holds {@code user:create} implicitly, so without a tenant check on
 * the body's {@code tenantId} an admin of tenant A could create a user inside tenant B.
 * The guard must refuse that with 403 before the use case runs, create within the
 * caller's own tenant, and leave ROOT able to create in any tenant (or tenant-less).</p>
 */
@SpringJUnitConfig(UserCreateTenantGuardSecurityTest.Config.class)
@DisplayName("POST /api/v1/users: tenant-scoped callers may only create within their own tenant")
class UserCreateTenantGuardSecurityTest {

    static final UUID TENANT_A = UUID.fromString("0a0a0a0a-0000-4000-8000-00000000000a");
    static final UUID TENANT_B = UUID.fromString("0b0b0b0b-0000-4000-8000-00000000000b");

    @TestConfiguration
    @EnableMethodSecurity
    static class Config {
        @Bean UserRepository userRepository() { return mock(UserRepository.class); }
        @Bean RoleRepository roleRepository() { return mock(RoleRepository.class); }
        @Bean ManageUserUseCase manageUserUseCase() { return mock(ManageUserUseCase.class); }
        @Bean ChangePasswordUseCase changePasswordUseCase() { return mock(ChangePasswordUseCase.class); }
        @Bean UserSettingsRepositoryPort userSettingsRepository() { return mock(UserSettingsRepositoryPort.class); }
        @Bean GuestLifecycleService guestLifecycleService() { return mock(GuestLifecycleService.class); }
        @Bean GuestInvitationRepositoryPort guestInvitationRepository() { return mock(GuestInvitationRepositoryPort.class); }
        @Bean TenantScopeResolver tenantScopeResolver() { return mock(TenantScopeResolver.class); }
        @Bean JpaTenantRepository tenantRepository() { return mock(JpaTenantRepository.class); }

        @Bean
        @SuppressWarnings("unchecked")
        TenantFilterBypass tenantFilterBypass() {
            TenantFilterBypass bypass = mock(TenantFilterBypass.class);
            when(bypass.runWithoutTenantFilter(any())).thenAnswer(inv -> ((Supplier<Object>) inv.getArgument(0)).get());
            return bypass;
        }

        @Bean(name = "rbac")
        RbacAuthorizationService rbac(UserRepository users, RoleRepository roles, TenantFilterBypass bypass) {
            return new RbacAuthorizationService(users, roles, bypass);
        }

        @Bean(name = "userSecurityService")
        UserSecurityService userSecurityService(UserRepository users) {
            return new UserSecurityService(users);
        }

        @Bean
        MethodSecurityExpressionHandler methodSecurityExpressionHandler(RbacAuthorizationService rbac) {
            DefaultMethodSecurityExpressionHandler handler = new DefaultMethodSecurityExpressionHandler();
            handler.setPermissionEvaluator(new RbacPermissionEvaluator(rbac));
            return handler;
        }

        @Bean
        UserController userController(ManageUserUseCase manageUsers,
                                      ChangePasswordUseCase changePassword,
                                      UserSettingsRepositoryPort settings,
                                      GuestLifecycleService guests,
                                      GuestInvitationRepositoryPort invitations,
                                      RbacAuthorizationService rbac,
                                      TenantScopeResolver scopeResolver,
                                      JpaTenantRepository tenants,
                                      UserRepository users) {
            return new UserController(manageUsers, changePassword, settings, guests, invitations,
                    rbac, scopeResolver, tenants, users);
        }
    }

    @Autowired UserController controller;
    @Autowired ManageUserUseCase manageUserUseCase;
    @Autowired UserRepository userRepository;

    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        Mockito.reset(manageUserUseCase, userRepository);
        when(manageUserUseCase.createUser(any())).thenAnswer(inv -> UserResponse.builder()
                .id(UUID.randomUUID().toString())
                .email("created@example.test")
                .tenantId(TENANT_A.toString())
                .build());
        mvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();
    }

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    @Nested
    @DisplayName("Tenant-scoped administrator")
    class TenantScopedAdmin {

        @Test
        void createUser_WhenBodyNamesAnotherTenant_ShouldReturn403AndNotCallTheUseCase() throws Exception {
            signedInAs("admin-a@example.test", UserType.TENANT_ADMIN, TENANT_A);

            mvc.perform(createUserBody(TENANT_B))
                    .andExpect(status().isForbidden());

            verify(manageUserUseCase, never()).createUser(any());
        }

        @Test
        void createUser_WhenBodyOmitsTenant_ShouldReturn403AndNotCallTheUseCase() throws Exception {
            signedInAs("admin-a@example.test", UserType.TENANT_ADMIN, TENANT_A);

            mvc.perform(post("/api/v1/users")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(validBody(null)))
                    .andExpect(status().isForbidden());

            verify(manageUserUseCase, never()).createUser(any());
        }

        @Test
        void createUser_WhenBodyNamesOwnTenant_ShouldCreate() throws Exception {
            signedInAs("admin-a@example.test", UserType.TENANT_ADMIN, TENANT_A);

            mvc.perform(createUserBody(TENANT_A))
                    .andExpect(status().isCreated());

            verify(manageUserUseCase).createUser(any());
        }
    }

    @Nested
    @DisplayName("Platform ROOT")
    class Root {

        @Test
        void createUser_WhenBodyNamesAnotherTenant_ShouldCreate() throws Exception {
            signedInAs("root@example.test", UserType.ROOT, null);

            mvc.perform(createUserBody(TENANT_B))
                    .andExpect(status().isCreated());

            verify(manageUserUseCase).createUser(any());
        }

        @Test
        void createUser_WhenBodyOmitsTenant_ShouldCreateTenantLessUser() throws Exception {
            signedInAs("root@example.test", UserType.ROOT, null);

            mvc.perform(post("/api/v1/users")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(validBody(null)))
                    .andExpect(status().isCreated());

            verify(manageUserUseCase).createUser(any());
        }
    }

    private static org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder createUserBody(UUID tenantId) {
        return post("/api/v1/users")
                .contentType(MediaType.APPLICATION_JSON)
                .content(validBody(tenantId));
    }

    private static String validBody(UUID tenantId) {
        return "{\"firstName\":\"Jane\",\"lastName\":\"Smith\",\"email\":\"created@example.test\","
                + "\"password\":\"Password123!\""
                + (tenantId == null ? "" : ",\"tenantId\":\"" + tenantId + "\"")
                + "}";
    }

    private void signedInAs(String email, UserType type, UUID tenantId) {
        User caller = User.builder()
                .id(UUID.randomUUID())
                .email(email)
                .userType(type)
                .tenant(tenantId == null ? null : Tenant.builder().id(tenantId).name("t").build())
                .build();
        when(userRepository.findByEmail(email)).thenReturn(Optional.of(caller));
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(email, "n/a", List.of()));
    }
}