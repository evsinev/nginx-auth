package com.payneteasy.nginxauth.util;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

public final class BackUrl {

    private BackUrl() {
    }

    /** Characters browsers send as they are but {@link URI} refuses. */
    private static final String ILLEGAL = " \"<>\\^`{|}";

    /**
     * Back URL of a protected request, from the raw request line. What browsers send there is wider than what
     * {@link #normalize} accepts ({@code ?q=a|b}), so such characters are percent-encoded. If the result still is
     * not a safe local URL (or is too long), the user returns to the site root instead of being unable to log in.
     */
    public static String fromRequestUri(String aRaw, int aMaxLength) {
        return encoded(aRaw, aMaxLength).orElse("/");
    }

    /** Back URL from a request parameter: the same characters are encoded, an unsafe value is refused. */
    public static Optional<String> fromParameter(String aRaw, int aMaxLength) {
        return encoded(aRaw, aMaxLength);
    }

    private static Optional<String> encoded(String aRaw, int aMaxLength) {
        if (aRaw == null || aRaw.length() > aMaxLength) {
            return Optional.empty();
        }
        StringBuilder sb = new StringBuilder(aRaw.length());
        boolean query = false;
        for (int i = 0; i < aRaw.length(); ) {
            int c = aRaw.codePointAt(i);
            i += Character.charCount(c);
            query |= c == '?';
            boolean brokenEscape = c == '%' && !(i + 1 < aRaw.length() && isHex(aRaw.charAt(i)) && isHex(aRaw.charAt(i + 1)));
            if (brokenEscape || c > 0x7E || ILLEGAL.indexOf(c) >= 0 || (!query && (c == '[' || c == ']'))) {
                for (byte b : Character.toString(c).getBytes(StandardCharsets.UTF_8)) {
                    sb.append(String.format("%%%02X", b));
                }
            } else {
                sb.appendCodePoint(c);
            }
        }
        return sb.length() > aMaxLength ? Optional.empty() : normalize(sb.toString());
    }

    /**
     * Jetty resolves dot segments in a redirect target, so {@code /.//evil.com} would leave as {@code //evil.com},
     * another host for the browser, and {@code /../x} would throw. Browsers never send such paths.
     */
    private static boolean hasDotSegment(String aPath) {
        for (String segment : aPath.split("/")) {
            String name = segment.split(";", 2)[0].replaceAll("(?i)%2e", ".");
            if (name.equals(".") || name.equals("..")) {
                return true;
            }
        }
        return false;
    }

    private static boolean isHex(char aChar) {
        return Character.digit(aChar, 16) >= 0;
    }

    public static Optional<String> normalize(String raw) {
        if (raw == null || raw.isEmpty()) {
            return Optional.empty();
        }
        if (!raw.startsWith("/")) {
            return Optional.empty();
        }
        if (raw.startsWith("//") || raw.startsWith("/\\")) {
            return Optional.empty();
        }
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == '\\' || Character.isISOControl(c)) {
                return Optional.empty();
            }
        }
        try {
            URI uri = URI.create(raw);
            if (uri.getScheme() != null || uri.getRawAuthority() != null) {
                return Optional.empty();
            }
            return hasDotSegment(uri.getRawPath()) ? Optional.empty() : Optional.of(raw);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }
}
