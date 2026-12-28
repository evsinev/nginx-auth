package com.payneteasy.nginxauth.service.impl;

import com.payneteasy.nginxauth.service.DirectoryUnavailableException;
import com.payneteasy.nginxauth.service.PasswordChangeOutcomeUnknownException;
import com.payneteasy.nginxauth.service.IOneTimePasswordService;
import org.junit.Test;

import javax.naming.AuthenticationException;
import javax.naming.CommunicationException;
import javax.naming.InvalidNameException;
import javax.naming.NameNotFoundException;
import javax.naming.NamingException;
import javax.naming.LimitExceededException;
import javax.naming.ServiceUnavailableException;
import javax.naming.TimeLimitExceededException;
import javax.naming.ldap.InitialLdapContext;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.fail;

public class AuthServiceImplTest {

    @Test
    public void failedBindRunsDummyCheckOnly() throws Exception {
        FakeOtp otp = new FakeOtp(true);
        AuthServiceImpl auth = new AuthServiceImpl(otp, (dn, password) -> {
            throw new AuthenticationException("invalid credentials");
        });
        try {
            auth.authenticate("alice", "bad", 123456L, false);
            fail("expected AuthenticationException");
        } catch (AuthenticationException e) {
            assertEquals("Authentication failed", e.getMessage());
        }
        assertEquals(1, otp.dummyChecks.get());
        assertEquals(0, otp.codeChecks.get());
    }

    @Test
    public void successfulBindWithBadOtpIsGenericFailure() throws Exception {
        FakeOtp otp = new FakeOtp(false);
        AuthServiceImpl auth = new AuthServiceImpl(otp, (dn, password) -> new InitialLdapContext());
        try {
            auth.authenticate("alice", "good", 123456L, false);
            fail("expected AuthenticationException");
        } catch (AuthenticationException e) {
            assertEquals("Authentication failed", e.getMessage());
        }
        assertEquals(0, otp.dummyChecks.get());
        assertEquals(1, otp.codeChecks.get());
    }

    @Test
    public void successfulBindWithGoodOtpPasses() throws Exception {
        FakeOtp otp = new FakeOtp(true);
        AuthServiceImpl auth = new AuthServiceImpl(otp, (dn, password) -> new InitialLdapContext());
        auth.authenticate("alice", "good", 123456L, false);
        assertEquals(0, otp.dummyChecks.get());
        assertEquals(1, otp.codeChecks.get());
        assertNotNull(otp.lastUsername);
        assertEquals("alice", otp.lastUsername);
    }

    @Test(timeout = 20_000)
    public void silentDirectoryIsNotAWrongPassword() throws Exception {
        try (java.net.ServerSocket silent = new java.net.ServerSocket(0, 50, java.net.InetAddress.getLoopbackAddress())) {
            String url = "ldap://127.0.0.1:" + silent.getLocalPort();
            AuthServiceImpl auth = new AuthServiceImpl(new FakeOtp(true), AuthServiceImpl.binder(url, 300, 300));
            long startedAt = System.nanoTime();
            assertUnavailable(() -> auth.authenticate("alice", "pw", false));
            assertUnavailable(() -> auth.authenticate("alice", "pw", 123456L, false));
            assertUnavailable(() -> auth.authenticatePrincipal("alice", "pw"));
            try {
                auth.changePassword("alice", "pw", "pw2");
                fail("expected DirectoryUnavailableException");
            } catch (PasswordChangeOutcomeUnknownException e) {
                fail("the change was not sent");
            } catch (DirectoryUnavailableException expected) {
            }
            assertEquals("the timeouts are applied", true, System.nanoTime() - startedAt < 10_000_000_000L);
        }
    }

    /** The connect timeout covers the bind too; everything after it is bounded by the read timeout only. */
    @Test(timeout = 20_000)
    public void directoryThatStopsAnsweringAfterTheBindIsNotWaitedForForever() throws Exception {
        byte[] bindSuccess = {0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00};
        try (java.net.ServerSocket server = new java.net.ServerSocket(0, 50, java.net.InetAddress.getLoopbackAddress())) {
            java.util.List<java.net.Socket> open = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
            Thread directory = new Thread(() -> {
                try {
                    while (true) {
                        java.net.Socket socket = server.accept();
                        open.add(socket);
                        socket.getInputStream().read(new byte[1024]);
                        socket.getOutputStream().write(bindSuccess);
                        socket.getOutputStream().flush();
                    }
                } catch (java.io.IOException closed) {
                    // the test is over
                }
            });
            directory.setDaemon(true);
            directory.start();
            AuthServiceImpl auth = new AuthServiceImpl(new FakeOtp(true), AuthServiceImpl.binder("ldap://127.0.0.1:" + server.getLocalPort(), 2_000, 300));
            assertUnavailable(() -> auth.authenticatePrincipal("alice", "pw"));
            try {
                auth.changePassword("alice", "pw", "pw2");
                fail("expected PasswordChangeOutcomeUnknownException");
            } catch (PasswordChangeOutcomeUnknownException expected) {
            }
            for (java.net.Socket socket : open) {
                socket.close();
            }
        }
    }

    @Test
    public void refusedPasswordChangeIsNotAnUnknownOutcome() throws Exception {
        for (NamingException refused : new NamingException[]{new ServiceUnavailableException("[LDAP: error code 51 - busy]"),
                new LimitExceededException("[LDAP: error code 11 - limit]"), new NamingException("[LDAP: error code 80 - other]")}) {
            assertEquals(refused.toString(), DirectoryUnavailableException.class, failureOfChange(refused).getClass());
        }
        for (NamingException lost : new NamingException[]{new CommunicationException("connection closed"), new NamingException("LDAP response read timed out"), new NamingException()}) {
            assertEquals(lost.toString(), PasswordChangeOutcomeUnknownException.class, failureOfChange(lost).getClass());
        }
        assertEquals("policy refusal", AuthenticationException.class,
                failureOfChange(new javax.naming.directory.InvalidAttributeValueException("[LDAP: error code 19]")).getClass());
    }

    private static AuthenticationException failureOfChange(NamingException aFailure) throws Exception {
        try {
            new AuthServiceImpl(new FakeOtp(true), (dn, password) -> new javax.naming.ldap.InitialLdapContext() {
                @Override
                public void modifyAttributes(String aName, javax.naming.directory.ModificationItem[] aItems) throws NamingException {
                    throw aFailure;
                }
            }).changePassword("alice", "pw", "pw2");
        } catch (AuthenticationException e) {
            return e;
        }
        throw new AssertionError("expected a failure");
    }

    @Test
    public void onlyDirectoryTroubleIsUnavailable() throws Exception {
        for (NamingException trouble : new NamingException[]{new CommunicationException("x"), new ServiceUnavailableException("x"),
                new TimeLimitExceededException("3"), new LimitExceededException("11"), new NamingException("read timed out")}) {
            assertUnavailable(() -> failing(trouble).authenticate("alice", "pw", false));
        }
        for (NamingException answer : new NamingException[]{new AuthenticationException("49"), new InvalidNameException("34"), new NameNotFoundException("32")}) {
            try {
                failing(answer).authenticate("alice", "pw", false);
                fail("expected AuthenticationException");
            } catch (DirectoryUnavailableException e) {
                fail(answer + " is an answer");
            } catch (AuthenticationException e) {
                assertEquals("Authentication failed", e.getMessage());
            }
        }
    }

    @Test
    public void zeroTimeoutIsRefused() {
        // for JNDI it means "wait forever"
        for (int[] timeouts : new int[][]{{0, 1}, {1, 0}, {-1, 1}}) {
            try {
                AuthServiceImpl.binder("ldap://localhost", timeouts[0], timeouts[1]);
                fail("expected IllegalArgumentException");
            } catch (IllegalArgumentException ignored) {
            }
        }
    }

    private static AuthServiceImpl failing(NamingException aFailure) {
        return new AuthServiceImpl(new FakeOtp(true), (dn, password) -> {
            throw aFailure;
        });
    }

    private interface Call {
        void run() throws Exception;
    }

    private static void assertUnavailable(Call aCall) throws Exception {
        try {
            aCall.run();
            fail("expected DirectoryUnavailableException");
        } catch (DirectoryUnavailableException expected) {
        }
    }

    private static final class FakeOtp implements IOneTimePasswordService {
        private final boolean accept;
        private final AtomicInteger dummyChecks = new AtomicInteger();
        private final AtomicInteger codeChecks = new AtomicInteger();
        private String lastUsername;

        private FakeOtp(boolean accept) {
            this.accept = accept;
        }

        @Override
        public boolean checkCode(String aUsername, long aCode) {
            lastUsername = aUsername;
            codeChecks.incrementAndGet();
            return accept;
        }

        @Override
        public void dummyCheck(long aCode) {
            dummyChecks.incrementAndGet();
        }

        @Override
        public boolean hasSecret(String aUsername) {
            return true;
        }
    }
}
