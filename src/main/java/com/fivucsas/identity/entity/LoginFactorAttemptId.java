package com.fivucsas.identity.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.io.Serializable;
import java.util.UUID;

/**
 * Composite primary key for {@link LoginFactorAttempt}: the strike counter is
 * kept per (user, auth method) so one factor's failures can never be cleared by
 * another factor succeeding (defect K3).
 */
@Embeddable
@Data
@NoArgsConstructor
@AllArgsConstructor
public class LoginFactorAttemptId implements Serializable {

    private static final long serialVersionUID = 1L;

    @Column(name = "user_id")
    private UUID userId;

    @Column(name = "auth_method")
    private String authMethod;

    public static LoginFactorAttemptId of(UUID userId, String authMethod) {
        return new LoginFactorAttemptId(userId, authMethod);
    }
}
