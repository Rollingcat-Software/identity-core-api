package com.fivucsas.identity.config;

import com.fivucsas.identity.entity.Tenant;
import com.fivucsas.identity.entity.TenantStatus;
import com.fivucsas.identity.repository.JpaTenantRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.Mockito.when;

/**
 * K5 F1 — the catch-all tenant startup check must log a WARN and let the
 * application boot (never crash) when the configured slug is absent, inactive or
 * the lookup itself fails.
 */
@ExtendWith(MockitoExtension.class)
@DisplayName("DefaultTenantSlugStartupCheck Tests")
class DefaultTenantSlugStartupCheckTest {

    @Mock
    private JpaTenantRepository tenantRepository;

    @InjectMocks
    private DefaultTenantSlugStartupCheck check;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(check, "defaultTenantSlug", "fivucsas");
    }

    @Test
    @DisplayName("missing catch-all tenant warns but does not fail startup")
    void missingTenantDoesNotFailStartup() {
        when(tenantRepository.findBySlug("fivucsas")).thenReturn(Optional.empty());

        assertThatCode(check::verifyCatchAllTenantExists).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("blank configured slug warns but does not fail startup")
    void blankSlugDoesNotFailStartup() {
        ReflectionTestUtils.setField(check, "defaultTenantSlug", "  ");

        assertThatCode(check::verifyCatchAllTenantExists).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("repository failure during the check does not fail startup")
    void lookupFailureDoesNotFailStartup() {
        when(tenantRepository.findBySlug("fivucsas")).thenThrow(new IllegalStateException("db warming up"));

        assertThatCode(check::verifyCatchAllTenantExists).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("present ACTIVE tenant passes")
    void presentActiveTenantPasses() {
        Tenant tenant = Tenant.builder()
                .id(UUID.randomUUID())
                .name("Fivucsas")
                .slug("fivucsas")
                .contactEmail("info@fivucsas.com")
                .status(TenantStatus.ACTIVE)
                .build();
        when(tenantRepository.findBySlug("fivucsas")).thenReturn(Optional.of(tenant));

        assertThatCode(check::verifyCatchAllTenantExists).doesNotThrowAnyException();
    }
}