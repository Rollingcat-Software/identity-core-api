package com.fivucsas.identity.domain.model.liveness;

import org.mockito.ArgumentMatchers;

import java.util.UUID;
import java.util.function.Predicate;

/** Mockito matchers for the recorded liveness decisions. */
public final class Decisions {

    private Decisions() {
    }

    public static FaceLivenessDecision decision(UUID userId, FaceLivenessDecision.Event event) {
        return decision(userId, event, d -> true);
    }

    public static FaceLivenessDecision decision(UUID userId, FaceLivenessDecision.Event event,
                                                Predicate<FaceLivenessDecision> also) {
        return ArgumentMatchers.argThat(d -> d != null && userId.equals(d.userId())
                && d.event() == event && also.test(d));
    }

    public static FaceLivenessDecision ofEvent(FaceLivenessDecision.Event event) {
        return ArgumentMatchers.argThat(d -> d != null && d.event() == event);
    }
}
