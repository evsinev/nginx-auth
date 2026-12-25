package com.payneteasy.nginxauth.util;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class BackUrlTest {

    @Test
    public void acceptsRelativePathWithQuery() {
        assertEquals("/a?b=1", BackUrl.normalize("/a?b=1").get());
    }

    @Test
    public void rejectsAbsoluteAndDangerousValues() {
        assertFalse(BackUrl.normalize("https://evil").isPresent());
        assertFalse(BackUrl.normalize("//evil").isPresent());
        assertFalse(BackUrl.normalize("/\\evil").isPresent());
        assertFalse(BackUrl.normalize("javascript:alert(1)").isPresent());
        assertFalse(BackUrl.normalize("/ok\r\n").isPresent());
        assertFalse(BackUrl.normalize("").isPresent());
        assertFalse(BackUrl.normalize(null).isPresent());
    }

    @Test
    public void requestUriKeepsWhatBrowsersSendRaw() {
        assertEquals("/app?q=a%7Cb", BackUrl.fromRequestUri("/app?q=a|b", 2048));
        assertEquals("/a%5B1%5D?f[0]=%7B%22x%22%7D", BackUrl.fromRequestUri("/a[1]?f[0]={\"x\"}", 2048));
        assertEquals("/app?q=%5Ex%60%3C%3E%5C", BackUrl.fromRequestUri("/app?q=^x`<>\\", 2048));
        assertEquals("/app?discount=50%25&x=%257", BackUrl.fromRequestUri("/app?discount=50%&x=%7", 2048));
        assertEquals("valid escapes are not touched", "/a%2Fb?c=%7C&d=1+2", BackUrl.fromRequestUri("/a%2Fb?c=%7C&d=1+2", 2048));
        assertEquals("/app?q=%C3%A9", BackUrl.fromRequestUri("/app?q=\u00e9", 2048));
    }

    @Test
    public void unsafeRequestUriReturnsToRoot() {
        for (String uri : new String[]{null, "", "//evil.example", "/\\/evil.example\n", "https://evil.example/", "*", "/ok\r\nX: y", "/" + "a".repeat(2048)}) {
            assertEquals("/", BackUrl.fromRequestUri(uri, 2048));
        }
        // the backslash browsers read as a second slash is encoded, so the target stays on this host
        assertEquals("/%5Cevil.example", BackUrl.fromRequestUri("/\\evil.example", 2048));
    }

    @Test
    public void rejectsControlCharacters() {
        assertFalse(BackUrl.normalize("/ok\n").isPresent());
        assertFalse(BackUrl.normalize("/ok\t").isPresent());
    }

    @Test
    public void acceptsPlainRelativePath() {
        assertTrue(BackUrl.normalize("/ok").isPresent());
    }
}
