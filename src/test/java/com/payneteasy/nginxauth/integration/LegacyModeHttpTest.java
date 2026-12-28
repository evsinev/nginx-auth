package com.payneteasy.nginxauth.integration;

import com.payneteasy.nginxauth.policy.PolicySet;
import org.junit.After;
import org.junit.Test;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * WEBAUTHN_ENABLED=false: the original nonce-based flow, no binding cookie, no login context.
 */
public class LegacyModeHttpTest {

    private static final Pattern NONCE = Pattern.compile("name=\"j_nonce\" value=\"([^\"]+)\"");

    private TestServer server;

    @After
    public void tearDown() throws Exception {
        if (server != null) {
            server.close();
        }
    }

    @Test
    public void totpLoginAndAuthRequest() throws Exception {
        server = new TestServer(false, PolicySet.EMPTY, true);
        server.user("alice", "pw");
        server.totpUsers.put("alice", true);
        Browser browser = new Browser(server.port);

        Browser.Response page = browser.get("/auth?back=%2Fapp");
        assertEquals(200, page.status);
        assertNull(browser.cookies.get("__Host-AUTH_BINDING"));
        assertFalse(page.body.contains("j_csrf"));
        Matcher nonce = NONCE.matcher(page.body);
        assertEquals(true, nonce.find());

        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("j_username", "alice");
        fields.put("j_password", "pw");
        fields.put("j_code", TestServer.TOTP_CODE);
        fields.put("j_nonce", nonce.group(1));
        fields.put("back", "/app");
        Browser.Response login = browser.postForm("/auth/login", fields, null);
        assertEquals(302, login.status);
        assertNotNull(browser.cookies.get("AUTH_TOKEN"));

        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("X-Original-URI", "/app");
        headers.put("X-Policy-Id", "anything");
        assertEquals(200, browser.get("/auth/nginx-auth-request-check", headers).status);

        Browser anonymous = new Browser(server.port);
        Browser.Response denied = anonymous.get("/auth/nginx-auth-request-check", headers);
        assertEquals(401, denied.status);
        assertNull(denied.header("X-Login-Context"));

        assertEquals(200, browser.get("/auth/logout").status);
        assertEquals(401, browser.get("/auth/nginx-auth-request-check", headers).status);
    }

    @Test
    public void backUrlStaysOnThisHost() throws Exception {
        server = new TestServer(false, PolicySet.EMPTY, true);
        user("legacy-back");
        for (String back : new String[]{"/.//evil.com", "/x/..//evil.com", "/../x", "https://evil.com/"}) {
            Browser browser = new Browser(server.port);
            Browser.Response login = login(browser, "/auth/login", "legacy-back", "pw", back);
            assertEquals(back, 200, login.status);
            assertNull(back, browser.cookies.get("AUTH_TOKEN"));
        }
        // the whole way of a protected page, with characters browsers leave as they are
        Browser browser = new Browser(server.port);
        Browser.Response denied = browser.get("/srvlog/s?q=a%7Cb");
        assertEquals("/auth?back=%2Fsrvlog%2Fs%3Fq%3Da%257Cb", denied.header("Location").replaceFirst("^https?://[^/]+", ""));
        assertFalse(browser.get("/auth?back=/srvlog/s?q=a%7Cb%7Bx%7D").body.contains("Bad back url"));
        Browser.Response login = login(browser, "/auth/login", "legacy-back", "pw", "/srvlog/s?q=a|b{x}");
        assertEquals(302, login.status);
        assertEquals("/srvlog/s?q=a%7Cb%7Bx%7D", login.header("Location").replaceFirst("^https?://[^/]+", ""));
        // nginx error_page passes the request URI itself, whatever it is
        for (String uri : new String[]{"/srvlog/" + "a".repeat(2100), "/a/../b", "//x"}) {
            assertTrue(uri, new Browser(server.port).get("/auth?back=" + uri).body.contains("name=\"back\" value=\"/\""));
        }
        // a URL too long to carry does not make the login impossible
        assertEquals("/auth?back=%2F", new Browser(server.port).get("/srvlog/" + "a".repeat(2100)).header("Location").replaceFirst("^https?://[^/]+", ""));
    }

    @Test
    public void passwordChangeEndsOtherSessionsAndLoginsInProgress() throws Exception {
        server = new TestServer(false, PolicySet.EMPTY, true);
        user("legacy-change");
        Browser stolen = new Browser(server.port);
        login(stolen, "/auth/login", "legacy-change", "pw", "/app");
        assertEquals(200, check(stolen));

        // the thief's login with the old password passes the bind and waits while the owner changes the password
        java.util.concurrent.CountDownLatch bound = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch changed = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicBoolean first = new java.util.concurrent.atomic.AtomicBoolean(true);
        server.afterBind = () -> {
            if (first.compareAndSet(true, false)) {
                bound.countDown();
                await(changed);
            }
        };
        Browser thief = new Browser(server.port);
        java.util.concurrent.CompletableFuture<Browser.Response> late = java.util.concurrent.CompletableFuture.supplyAsync(() -> {
            try {
                return login(thief, "/auth/login", "legacy-change", "pw", "/app");
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
        await(bound);
        Browser owner = new Browser(server.port);
        assertEquals(302, login(owner, "/auth/change-password", "legacy-change", "pw", "/app").status);
        changed.countDown();

        assertEquals(200, late.get().status);
        assertNull(thief.cookies.get("AUTH_TOKEN"));
        assertEquals(401, check(stolen));
        assertEquals(200, check(owner));
    }

    @Test
    public void lostAnswerToAPasswordChangeEndsSessionsToo() throws Exception {
        server = new TestServer(false, PolicySet.EMPTY, true);
        user("legacy-lost");
        Browser old = new Browser(server.port);
        login(old, "/auth/login", "legacy-lost", "pw", "/app");
        server.changeDown = true;
        assertTrue(login(new Browser(server.port), "/auth/change-password", "legacy-lost", "pw", "/app").body.contains("temporarily unavailable"));
        assertEquals("nothing was changed", 200, check(old));
        server.changeDown = false;
        server.loseChangeAnswer = true;
        Browser owner = new Browser(server.port);
        assertTrue(login(owner, "/auth/change-password", "legacy-lost", "pw", "/app").body.contains("did not answer"));
        assertNull(owner.cookies.get("AUTH_TOKEN"));
        assertEquals(401, check(old));
    }

    @Test
    public void directoryOutageDoesNotLockUsers() throws Exception {
        server = new TestServer(false, PolicySet.EMPTY, true);
        user("legacy-outage");
        server.ldapDown = true;
        for (int i = 0; i < 5; i++) {
            Browser.Response down = login(new Browser(server.port), "/auth/login", "legacy-outage", "pw", "/app");
            assertTrue("attempt " + i, down.body.contains("temporarily unavailable"));
        }
        server.ldapDown = false;
        assertEquals(302, login(new Browser(server.port), "/auth/login", "legacy-outage", "pw", "/app").status);
    }

    @Test
    public void parallelGuessesAndSpellingsDoNotOutrunTheCounter() throws Exception {
        server = new TestServer(false, PolicySet.EMPTY, true);
        user("legacy-guess");
        java.util.concurrent.atomic.AtomicInteger binds = new java.util.concurrent.atomic.AtomicInteger();
        server.onBind = password -> {
            binds.incrementAndGet();
            try {
                Thread.sleep(300);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
        String[] spellings = {"legacy-guess", "Legacy-Guess", "LEGACY-GUESS", " legacy-guess "};
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(24);
        try {
            java.util.List<java.util.concurrent.Future<Browser.Response>> guesses = new java.util.ArrayList<>();
            for (int i = 0; i < 24; i++) {
                String spelling = spellings[i % spellings.length];
                String password = "bad" + i;
                guesses.add(pool.submit(() -> login(new Browser(server.port), "/auth/login", spelling, password, "/app")));
            }
            for (java.util.concurrent.Future<Browser.Response> guess : guesses) {
                assertTrue(guess.get().body.contains("Authentication failed"));
            }
        } finally {
            pool.shutdownNow();
        }
        assertEquals("LOGIN_MAX_FAILURES", 2, binds.get());
    }

    private void user(String aLogin) {
        server.user(aLogin, "pw");
        server.totpUsers.put(aLogin, true);
    }

    private static void await(java.util.concurrent.CountDownLatch aLatch) {
        try {
            assertTrue(aLatch.await(10, java.util.concurrent.TimeUnit.SECONDS));
        } catch (InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }

    private static int check(Browser aBrowser) throws Exception {
        return aBrowser.get("/auth/nginx-auth-request-check").status;
    }

    private static Browser.Response login(Browser aBrowser, String aPath, String aLogin, String aPassword, String aBack) throws Exception {
        Matcher nonce = NONCE.matcher(aBrowser.get("/auth?back=%2Fapp").body);
        assertTrue(nonce.find());
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("j_username", aLogin);
        fields.put("j_password", aPassword);
        fields.put("j_code", TestServer.TOTP_CODE);
        fields.put("j_password_new_1", "pw2");
        fields.put("j_password_new_2", "pw2");
        fields.put("j_nonce", nonce.group(1));
        fields.put("back", aBack);
        return aBrowser.postForm(aPath, fields, null);
    }
}
