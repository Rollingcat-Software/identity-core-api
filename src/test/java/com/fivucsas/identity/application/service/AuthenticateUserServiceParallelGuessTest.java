package com.fivucsas.identity.application.service;

import com.fivucsas.identity.application.dto.command.AuthenticateUserCommand;
import com.fivucsas.identity.application.port.output.AuditLogPort;
import com.fivucsas.identity.application.port.output.PasswordEncoderPort;
import com.fivucsas.identity.application.service.transaction.TrackingTransactionManager;
import com.fivucsas.identity.application.service.transaction.TransactionRunner;
import com.fivucsas.identity.domain.exception.AccountLockedException;
import com.fivucsas.identity.domain.exception.InvalidCredentialsException;
import com.fivucsas.identity.domain.model.auth.AuthMethodType;
import com.fivucsas.identity.domain.repository.UserRepository;
import com.fivucsas.identity.entity.User;
import com.fivucsas.identity.entity.UserStatus;
import com.fivucsas.identity.testsupport.StrikeTable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionStatus;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** Password guesses sent at the same moment share one budget of five, like guesses sent one by one. */
@DisplayName("AuthenticateUserService: parallel password guesses")
class AuthenticateUserServiceParallelGuessTest {

    private static final int GUESSES = 20;
    private static final int MAX_STRIKES = 5;

    @Test
    void twentyParallelWrongPasswords_compareAtMostFive() throws Exception {
        StrikeTable strikes = new StrikeTable();
        TransactionRunner runner = new TransactionRunner(new PerThreadTransactionManager());
        AuditLogPort audit = mock(AuditLogPort.class);
        User user = User.builder().id(UUID.randomUUID()).email("user@example.com").passwordHash("hash")
                .status(UserStatus.ACTIVE).build();
        UserRepository users = mock(UserRepository.class);
        when(users.findByEmail(any())).thenReturn(Optional.of(user));
        AtomicInteger compared = new AtomicInteger();
        CyclicBarrier slowComparison = new CyclicBarrier(GUESSES);
        PasswordEncoderPort encoder = mock(PasswordEncoderPort.class);
        when(encoder.matches(any(), any())).thenAnswer(call -> {
            compared.incrementAndGet();
            try {
                // Holds every comparison until all guesses are inside one, or a second has passed.
                slowComparison.await(1, TimeUnit.SECONDS);
            } catch (Exception notEverybodyCame) {
                // expected once the limit works
            }
            return false;
        });
        LoginAccountStateGuard guard = new LoginAccountStateGuard(
                mock(com.fivucsas.identity.repository.UserRepository.class), strikes.repository(), audit, runner);
        AuthenticateUserService service = service(users, encoder, guard, runner, audit);

        List<Class<?>> refusals = new ArrayList<>();
        ExecutorService pool = Executors.newFixedThreadPool(GUESSES);
        try {
            List<Future<Class<?>>> answers = new ArrayList<>();
            for (int i = 0; i < GUESSES; i++) {
                String guess = "guess-" + i;
                answers.add(pool.submit(() -> refusal(service, guess)));
            }
            for (Future<Class<?>> answer : answers) {
                refusals.add(answer.get(30, TimeUnit.SECONDS));
            }
        } finally {
            pool.shutdownNow();
        }

        assertThat(compared.get()).isEqualTo(MAX_STRIKES);
        assertThat(strikes.strikes(user.getId(), AuthMethodType.PASSWORD.name())).isEqualTo(MAX_STRIKES);
        // Which of the five learn that they locked the account depends on the row lock of the
        // database; LoginConnectionPoolIT checks the exact split.
        assertThat(refusals).hasSize(GUESSES)
                .isSubsetOf(InvalidCredentialsException.class, AccountLockedException.class);
    }

    private static Class<?> refusal(AuthenticateUserService service, String password) {
        try {
            service.execute(AuthenticateUserCommand.builder().email("user@example.com").password(password)
                    .ipAddress("10.0.0.1").userAgent("test-agent").build());
            return null;
        } catch (RuntimeException e) {
            return e.getClass();
        }
    }

    /** The service with mocks for everything a refused password never reaches. */
    private static AuthenticateUserService service(Object... realOnes) throws Exception {
        var constructor = AuthenticateUserService.class.getDeclaredConstructors()[0];
        Class<?>[] types = constructor.getParameterTypes();
        Object[] arguments = new Object[types.length];
        for (int i = 0; i < types.length; i++) {
            Class<?> type = types[i];
            arguments[i] = java.util.Arrays.stream(realOnes).filter(type::isInstance).findFirst()
                    .orElseGet(() -> mock(type));
        }
        return (AuthenticateUserService) constructor.newInstance(arguments);
    }

    /** {@link TrackingTransactionManager} counts for one thread; every guess gets its own. */
    private static final class PerThreadTransactionManager implements PlatformTransactionManager {
        private final ThreadLocal<PlatformTransactionManager> delegate =
                ThreadLocal.withInitial(TrackingTransactionManager::new);

        @Override
        public TransactionStatus getTransaction(TransactionDefinition definition) {
            return delegate.get().getTransaction(definition);
        }

        @Override
        public void commit(TransactionStatus status) {
            delegate.get().commit(status);
        }

        @Override
        public void rollback(TransactionStatus status) {
            delegate.get().rollback(status);
        }
    }
}
