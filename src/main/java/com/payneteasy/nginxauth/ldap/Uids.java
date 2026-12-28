package com.payneteasy.nginxauth.ldap;

import java.util.Locale;

/**
 * LDAP compares {@code uid} without case, so everything that belongs to a user is looked up by {@link #key}: a
 * directory entry whose spelling changed keeps its security keys, and a revocation reaches all its sessions.
 */
public final class Uids {

    private Uids() {
    }

    public static String key(String aUid) {
        return aUid.toLowerCase(Locale.ROOT);
    }

    public static boolean same(String aLeft, String aRight) {
        return aLeft != null && aRight != null && key(aLeft).equals(key(aRight));
    }
}
