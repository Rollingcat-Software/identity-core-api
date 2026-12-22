package com.fivucsas.identity.application.service.biometric;

import java.util.List;

/**
 * The shape every client-computed embedding must have before it is compared or stored.
 *
 * <p>A length check alone is not enough: a value such as {@code 1e39} is a valid JSON
 * number but overflows the processor's 32-bit floats to infinity, and a similarity
 * computed from infinities is not a number.</p>
 */
public enum EmbeddingFormat {

    /** Facenet512 face embedding. */
    FACE(512),
    /** Resemblyzer speaker embedding. */
    VOICE(256);

    /** Embeddings are L2-normalised (each value at most 1); raw model output stays far below this. */
    public static final double MAX_ABSOLUTE_VALUE = 1_000.0;

    private final int dimension;

    EmbeddingFormat(int dimension) {
        this.dimension = dimension;
    }

    public int dimension() {
        return dimension;
    }

    /** @return null when the vector is usable, otherwise a short description of the first problem */
    public String problemOf(List<?> values) {
        if (values.size() != dimension) {
            return "embedding must contain exactly " + dimension + " numbers";
        }
        return problemOfValues(values);
    }

    /** The value rule alone, for callers whose length is checked elsewhere. */
    public static String problemOfValues(List<?> values) {
        for (Object value : values) {
            if (!(value instanceof Number number)) {
                return "embedding must be a list of numbers";
            }
            // Written so that NaN fails it as well.
            if (!(Math.abs(number.doubleValue()) <= MAX_ABSOLUTE_VALUE)) {
                return "embedding values must be finite and between -1000 and 1000";
            }
        }
        return null;
    }
}
