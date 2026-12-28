package com.payneteasy.nginxauth.service;

/** The connection was lost after the bind; the change may have been sent: either password may be valid now. */
public class PasswordChangeOutcomeUnknownException extends DirectoryUnavailableException {

    public static final String USER_MESSAGE = "The directory did not answer. Try to log in with the new password, then with the old one";

    public PasswordChangeOutcomeUnknownException(String aExplanation) {
        super(aExplanation);
    }
}
