package com.fivucsas.identity.infrastructure.adapter;

import com.fivucsas.identity.application.port.output.UserRegistrationPort;
import com.fivucsas.identity.entity.RefreshToken;
import com.fivucsas.identity.entity.Tenant;
import com.fivucsas.identity.entity.UserStatus;
import com.fivucsas.identity.infrastructure.persistence.mapper.UserMapper;
import com.fivucsas.identity.repository.JpaTenantRepository;
import com.fivucsas.identity.repository.UserRepository;
import com.fivucsas.identity.service.RefreshTokenService;
import jakarta.persistence.EntityNotFoundException;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Repository;

/**
 * Infrastructure adapter for {@link UserRegistrationPort}.
 *
 * <p>Owns every {@code entity.User} construction/read on the registration path:
 * builds the JPA entity, persists it, mints the initial refresh token and maps
 * the saved entity back to the pure domain model. Application code therefore
 * never touches {@code entity.User} (hexagonal boundary, see
 * {@code UserDomainBoundaryTest}).</p>
 */
@Repository
@RequiredArgsConstructor
public class UserRegistrationAdapter implements UserRegistrationPort {

    private final UserRepository jpaUserRepository;
    private final JpaTenantRepository tenantRepository;
    private final RefreshTokenService refreshTokenService;

    @Override
    public RegistrationOutcome register(NewUserRegistration registration) {
        Tenant tenant = tenantRepository.findById(registration.tenantId())
                .orElseThrow(() -> new EntityNotFoundException(
                        "Tenant not found: " + registration.tenantId()));

        com.fivucsas.identity.entity.User newUser = com.fivucsas.identity.entity.User.builder()
                .email(registration.email())
                .passwordHash(registration.passwordHash())
                .firstName(registration.firstName())
                .lastName(registration.lastName())
                .tenant(tenant)
                .status(UserStatus.ACTIVE)
                .isBiometricEnrolled(false)
                .verificationCount(0)
                .build();

        com.fivucsas.identity.entity.User savedUser = jpaUserRepository.save(newUser);
        RefreshToken refreshToken = refreshTokenService.createRefreshToken(
                savedUser, registration.ipAddress(), registration.userAgent());

        return new RegistrationOutcome(UserMapper.toDomain(savedUser), refreshToken);
    }
}