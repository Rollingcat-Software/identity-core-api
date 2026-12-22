package com.fivucsas.identity.infrastructure.adapter;

import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.HttpServerErrorException;
import org.springframework.web.client.RestClientException;

import java.util.Arrays;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

/**
 * One lane of outbound biometric-processor calls: its own circuit breaker and its own
 * bulkhead, so trouble in one lane never refuses the calls of another.
 *
 * <p>The breaker protects callers from waiting for a dead processor, so only signs of a
 * dead processor count: a timeout, a transport error, a gateway error or a bare 5xx. An
 * HTTP 500 whose body is the processor's own error report is an answer about one request
 * (for example a picture it could not store). It fails that request and nothing else;
 * counted as an outage, one caller with bad pictures could shut the lane for everybody.</p>
 */
@Slf4j
final class ProcessorLane {

    /** Breaker and bulkhead settings, the same for every lane. */
    record Settings(int slidingWindowSize, int minimumCalls, int failureRateThreshold, long waitOpenMs,
                    int halfOpenCalls, int maxConcurrentCalls, long maxWaitMs) {
    }

    /** The lane refused the call: nothing was sent to the processor. */
    static final class CallRefusedException extends RestClientException {
        CallRefusedException(String message) {
            super(message);
        }
    }

    private final String name;
    private final CircuitBreaker circuitBreaker;
    private final Bulkhead bulkhead;

    ProcessorLane(String name, Settings settings) {
        this.name = name;
        this.circuitBreaker = new CircuitBreaker(name, settings);
        this.bulkhead = new Bulkhead(settings.maxConcurrentCalls(), settings.maxWaitMs());
    }

    /**
     * Runs one call. A failure of the call itself is rethrown unchanged.
     *
     * @throws CallRefusedException when the breaker is open or every slot is taken
     */
    <T> T execute(Supplier<T> call) {
        if (!circuitBreaker.tryAcquirePermission()) {
            log.warn("Biometric processor lane {}: circuit breaker is OPEN, call refused", name);
            throw new CallRefusedException("circuit breaker open: " + name);
        }
        if (!bulkhead.tryAcquire()) {
            circuitBreaker.onIgnored();
            log.warn("Biometric processor lane {}: bulkhead is full, call refused", name);
            throw new CallRefusedException("bulkhead full: " + name);
        }
        try {
            T result = call.get();
            circuitBreaker.onSuccess();
            return result;
        } catch (HttpClientErrorException e) {
            circuitBreaker.onSuccess();
            throw e;
        } catch (RuntimeException | Error e) {
            // Every way out settles the permit: an Error must also count as a
            // failed probe, otherwise the breaker stays HALF_OPEN with the
            // permit consumed and never admits another call.
            if (isAnswerAboutOneRequest(e)) {
                circuitBreaker.onIgnored();
            } else {
                circuitBreaker.onFailure();
            }
            throw e;
        } finally {
            bulkhead.release();
        }
    }

    private static boolean isAnswerAboutOneRequest(Throwable failure) {
        return failure instanceof HttpServerErrorException e
                && e.getStatusCode().value() == HttpStatus.INTERNAL_SERVER_ERROR.value()
                && ProcessorError.isErrorReport(e);
    }

    /** Count-based sliding-window circuit breaker (CLOSED -> OPEN -> HALF_OPEN -> CLOSED). */
    private static final class CircuitBreaker {
        enum State { CLOSED, OPEN, HALF_OPEN }

        private final String lane;
        private final boolean[] window;
        private final int minimumCalls;
        private final int failureRateThreshold;
        private final long waitOpenNanos;
        private final int halfOpenCalls;

        private State state = State.CLOSED;
        private int cursor;
        private int callsInWindow;
        private int failuresInWindow;
        private long openedAtNanos;
        private int halfOpenSuccesses;
        private int halfOpenPermitted;

        CircuitBreaker(String lane, Settings settings) {
            this.lane = lane;
            this.window = new boolean[Math.max(1, settings.slidingWindowSize())];
            this.minimumCalls = Math.max(1, settings.minimumCalls());
            this.failureRateThreshold = settings.failureRateThreshold();
            this.waitOpenNanos = TimeUnit.MILLISECONDS.toNanos(Math.max(0, settings.waitOpenMs()));
            this.halfOpenCalls = Math.max(1, settings.halfOpenCalls());
        }

        synchronized boolean tryAcquirePermission() {
            if (state == State.OPEN) {
                if (System.nanoTime() - openedAtNanos >= waitOpenNanos) {
                    state = State.HALF_OPEN;
                    halfOpenSuccesses = 0;
                    halfOpenPermitted = 0;
                } else {
                    return false;
                }
            }
            if (state == State.HALF_OPEN) {
                // permitted-number-of-calls-in-half-open-state: cap the probes
                // admitted while the breaker is testing recovery.
                if (halfOpenPermitted >= halfOpenCalls) {
                    return false;
                }
                halfOpenPermitted++;
                return true;
            }
            return true;
        }

        synchronized void onIgnored() {
            // Neither a success nor a failure (bulkhead refusal, answer about one
            // request): record nothing, but return any half-open probe permit so
            // it is not leaked.
            if (state == State.HALF_OPEN && halfOpenPermitted > 0) {
                halfOpenPermitted--;
            }
        }

        synchronized void onSuccess() {
            if (state == State.HALF_OPEN) {
                if (++halfOpenSuccesses >= halfOpenCalls) {
                    close();
                }
                return;
            }
            if (state == State.CLOSED) {
                record(false);
            }
        }

        synchronized void onFailure() {
            if (state == State.HALF_OPEN) {
                open();
                return;
            }
            if (state == State.CLOSED) {
                record(true);
                if (callsInWindow >= minimumCalls
                        && failuresInWindow * 100 >= callsInWindow * failureRateThreshold) {
                    open();
                }
            }
        }

        private void record(boolean failure) {
            if (callsInWindow < window.length) {
                callsInWindow++;
            }
            if (window[cursor]) {
                failuresInWindow--;
            }
            window[cursor] = failure;
            if (failure) {
                failuresInWindow++;
            }
            cursor = (cursor + 1) % window.length;
        }

        private void open() {
            state = State.OPEN;
            openedAtNanos = System.nanoTime();
            Arrays.fill(window, false);
            cursor = 0;
            callsInWindow = 0;
            failuresInWindow = 0;
            halfOpenPermitted = 0;
            log.warn("Biometric processor lane {}: circuit breaker opened", lane);
        }

        private void close() {
            state = State.CLOSED;
            Arrays.fill(window, false);
            cursor = 0;
            callsInWindow = 0;
            failuresInWindow = 0;
            halfOpenSuccesses = 0;
            halfOpenPermitted = 0;
            log.info("Biometric processor lane {}: circuit breaker closed", lane);
        }

    }

    /** Bounded concurrent outbound calls to the biometric processor. */
    private static final class Bulkhead {
        private final Semaphore permits;
        private final long maxWaitMs;

        Bulkhead(int maxConcurrentCalls, long maxWaitMs) {
            this.permits = new Semaphore(Math.max(1, maxConcurrentCalls), true);
            this.maxWaitMs = Math.max(0, maxWaitMs);
        }

        boolean tryAcquire() {
            try {
                if (maxWaitMs <= 0) {
                    return permits.tryAcquire();
                }
                return permits.tryAcquire(maxWaitMs, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }

        void release() {
            permits.release();
        }
    }
}
