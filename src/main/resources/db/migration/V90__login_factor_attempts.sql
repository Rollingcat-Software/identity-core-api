-- Defect K3: per-(user, auth method) strike counters and lock windows.
--
-- The legacy counter lived on users.failed_login_attempts and was reset by ANY
-- successful factor. A caller who knows the password could therefore loop
-- "fail FACE 4x -> submit password (counter reset) -> fail FACE again" with no
-- bound. Keeping strikes per factor makes a password success reset only
-- PASSWORD, while FACE locks on its own after 5 failures. All counters are
-- cleared only when the whole MFA flow completes.
--
-- The legacy users.failed_login_attempts / users.locked_until columns are
-- retained: LoginAccountStateGuard still honours an existing account-level lock
-- (administrative / legacy rows), it just no longer derives one from factor
-- failures.
CREATE TABLE IF NOT EXISTS login_factor_attempts (
    user_id         UUID        NOT NULL,
    auth_method     VARCHAR(50) NOT NULL,
    failed_attempts INTEGER     NOT NULL DEFAULT 0,
    locked_until    TIMESTAMPTZ,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT pk_login_factor_attempts PRIMARY KEY (user_id, auth_method),
    CONSTRAINT fk_login_factor_attempts_user FOREIGN KEY (user_id)
        REFERENCES users (id) ON DELETE CASCADE
);

COMMENT ON TABLE login_factor_attempts IS
    'Per-(user, auth method) failed-attempt counter + lock window (K3 per-factor lockout)';
