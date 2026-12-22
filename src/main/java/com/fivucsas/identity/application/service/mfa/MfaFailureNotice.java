package com.fivucsas.identity.application.service.mfa;

/**
 * What a person is told when a step failed and we can say more than "failed": a stable
 * code for the client's own translation, and a plain English text for clients without one.
 *
 * <p>Only causes that say nothing about whether the submitted factor was right are
 * listed. The biometric processor checks for a live person BEFORE it compares faces, so
 * "not proven live" never reveals a match; a mismatch deliberately stays generic.
 */
public enum MfaFailureNotice {

    /** The picture did not prove a live person. */
    FACE_LIVENESS_NOT_PROVEN("We could not confirm that a live person is in front of the camera. "
            + "Take a new photo in even light, look straight at the camera and hold still. "
            + "A photo of a photo or of a screen is not accepted. "
            + "You can also choose another sign-in method."),
    /** The face check gave no answer: the service is down, or no usable face was found. */
    FACE_CHECK_INCOMPLETE("The face check could not be completed. "
            + "Make sure your whole face is visible and try again in a moment. "
            + "If it keeps failing, choose another sign-in method.");

    /** Text of the non-terminal {@code FACE_IMAGE_REQUIRED} challenge. */
    public static final String IMAGE_REQUIRED_MESSAGE =
            "This sign-in needs a photo from your camera, to check that a live person is there. "
                    + "Look at the camera and try again.";

    private final String message;

    MfaFailureNotice(String message) {
        this.message = message;
    }

    public String message() {
        return message;
    }

    /** The notice for an {@link MfaFailureReasons} value, or null when the failure stays generic. */
    public static MfaFailureNotice forReason(String failureReason) {
        if (failureReason == null) {
            return null;
        }
        return switch (failureReason) {
            case MfaFailureReasons.FACE_LIVENESS_NOT_PROVEN, MfaFailureReasons.FACE_SPOOF_DETECTED ->
                    FACE_LIVENESS_NOT_PROVEN;
            case MfaFailureReasons.FACE_VERIFIER_NO_VERDICT -> FACE_CHECK_INCOMPLETE;
            default -> null;
        };
    }
}
