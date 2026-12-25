package com.payneteasy.nginxauth.webauthn;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.LongSupplier;

/**
 * Login contexts created by auth_request: carry the policyId and back URL of the protected location
 * to the login page through an opaque id.
 *
 * <p>Every 401 creates one, so anonymous traffic can fill the store. It never refuses: the oldest context gives
 * way. A stored context only has to live until the browser follows the redirect: {@link #claim} returns it with
 * a signed id that carries the whole context and is valid for that browser only. The login form sends the signed
 * id back, so a flood cannot expire the login somebody is typing.
 */
public final class LoginContextStore {

    public record LoginContext(String contextId, String policyId, String back, String origin, String browserBinding, long expiresAt) {
    }

    private final long ttlMillis;
    private final int cap;
    private final LongSupplier clock;
    private final byte[] key = SecureTokens.randomBytes(32);
    // insertion order; guarded by this
    private final Map<String, LoginContext> unclaimed = new LinkedHashMap<>();
    private final Map<String, LoginContext> claimed   = new LinkedHashMap<>();

    /**
     * @param aCap limit of the unopened contexts and, separately, of the opened ones
     */
    public LoginContextStore(long aTtlMillis, int aCap, LongSupplier aClock) {
        ttlMillis = aTtlMillis;
        cap = aCap;
        clock = aClock;
    }

    public synchronized String create(String aPolicyId, String aBack, String aOrigin) {
        String id = SecureTokens.random();
        long now = clock.getAsLong();
        put(unclaimed, id, new LoginContext(id, aPolicyId, aBack, aOrigin, null, now + ttlMillis), now);
        return id;
    }

    /**
     * Binds the context to the browser on first use. Later uses must come from the same binding and origin.
     *
     * @param aContextId the id from {@link #create} or the signed one of a context claimed before
     */
    public synchronized Optional<LoginContext> claim(String aContextId, String aBinding, String aOrigin) {
        if (aContextId == null || aBinding == null || aOrigin == null) {
            return Optional.empty();
        }
        long now = clock.getAsLong();
        if (aContextId.indexOf('.') >= 0) {
            return verify(aContextId, aBinding).filter(signed -> isUsable(signed, aOrigin, now));
        }
        LoginContext context = claimed.get(aContextId);
        if (context != null) {
            return isUsable(context, aOrigin, now) && aBinding.equals(context.browserBinding()) ? Optional.of(context) : Optional.empty();
        }
        context = unclaimed.get(aContextId);
        if (context == null || !isUsable(context, aOrigin, now)) {
            return Optional.empty();
        }
        unclaimed.remove(aContextId);
        LoginContext bound = sign(context, aBinding);
        put(claimed, aContextId, bound, now); // for a reload of the login page
        return Optional.of(bound);
    }

    /** The fields hold no line breaks: the policy id and the origin come from the config, back is normalized. */
    private LoginContext sign(LoginContext aContext, String aBinding) {
        String fields = String.join("\n", Long.toString(aContext.expiresAt()), aContext.origin(), aContext.policyId(),
                aContext.back() == null ? "" : aContext.back());
        String payload = Base64.getUrlEncoder().withoutPadding().encodeToString(fields.getBytes(StandardCharsets.UTF_8));
        return new LoginContext(payload + "." + signature(payload, aBinding), aContext.policyId(), aContext.back(), aContext.origin(),
                aBinding, aContext.expiresAt());
    }

    private Optional<LoginContext> verify(String aSignedId, String aBinding) {
        int dot = aSignedId.indexOf('.');
        String payload = aSignedId.substring(0, dot);
        if (!SecureTokens.constantTimeEquals(signature(payload, aBinding), aSignedId.substring(dot + 1))) {
            return Optional.empty();
        }
        String[] fields = new String(Base64.getUrlDecoder().decode(payload), StandardCharsets.UTF_8).split("\n", -1);
        return Optional.of(new LoginContext(aSignedId, fields[2], fields[3].isEmpty() ? null : fields[3], fields[1], aBinding, Long.parseLong(fields[0])));
    }

    private String signature(String aPayload, String aBinding) {
        return SecureTokens.hmac(key, aPayload + ":" + aBinding);
    }

    private static boolean isUsable(LoginContext aContext, String aOrigin, long aNow) {
        return aContext.expiresAt() > aNow && aOrigin.equals(aContext.origin());
    }

    private void put(Map<String, LoginContext> aContexts, String aId, LoginContext aContext, long aNow) {
        aContexts.put(aId, aContext);
        Iterator<LoginContext> oldest = aContexts.values().iterator();
        while (oldest.hasNext()) {
            LoginContext context = oldest.next();
            if (context.expiresAt() > aNow && aContexts.size() <= cap) {
                break;
            }
            oldest.remove();
        }
    }

    synchronized int size() {
        return unclaimed.size() + claimed.size();
    }
}
