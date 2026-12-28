package com.payneteasy.nginxauth.service;

import javax.naming.AuthenticationException;

/**
 * The directory did not answer, so nothing is known about the password: the attempt must not be counted as a
 * wrong one. Extends {@link AuthenticationException} so that a caller that does not care still refuses the login.
 */
public class DirectoryUnavailableException extends AuthenticationException {

    public static final String USER_MESSAGE = "Service is temporarily unavailable. Please try again later.";

    public DirectoryUnavailableException(String aExplanation) {
        super(aExplanation);
    }
}
