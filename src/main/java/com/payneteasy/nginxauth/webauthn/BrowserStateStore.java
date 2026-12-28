package com.payneteasy.nginxauth.webauthn;

import com.payneteasy.nginxauth.ldap.Uids;
import com.payneteasy.nginxauth.ldap.LoginNames;

import java.lang.ref.ReferenceQueue;
import java.lang.ref.WeakReference;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.LongSupplier;
import java.util.function.UnaryOperator;

/**
 * Server side of the browser binding cookie: CSRF synchronizer token and the pending pre-authentication.
 *
 * <p>Any anonymous GET of the login page creates a state, so anonymous traffic can fill the store. It never
 * refuses: the least recently used state gives way, and nobody notices, because the binding is signed and the
 * CSRF token is derived from it: the state of an evicted login page is rebuilt from its cookie. The
 * pre-authentication cannot be rebuilt, so states that got one are kept apart and anonymous traffic cannot evict
 * them.
 */
public final class BrowserStateStore {

    /**
     * The {@code __Host-} prefix makes the browser refuse this cookie from another host: a neighbour under the
     * same parent domain cannot plant its own binding and share the victim's pending login.
     */
    public static final String COOKIE_NAME = "__Host-AUTH_BINDING";

    public static final class BrowserState {
        private final String binding;
        private final String csrfToken;
        private volatile PreAuth preAuth;
        private volatile long lastSeen;
        private volatile long generation;

        private BrowserState(String binding, String csrfToken, long now) {
            this.binding = binding;
            this.csrfToken = csrfToken;
            this.lastSeen = now;
        }

        public String binding() {
            return binding;
        }

        public String csrfToken() {
            return csrfToken;
        }

        public PreAuth preAuth() {
            return preAuth;
        }

        /** Number of the last logout in the login sequence; a request with a smaller number must not publish anything. */
        public long generation() {
            return generation;
        }
    }

    private static final class LiveRef extends WeakReference<BrowserState> {
        private final String binding;

        private LiveRef(BrowserState aState, ReferenceQueue<BrowserState> aQueue) {
            super(aState, aQueue);
            binding = aState.binding;
        }
    }

    private final long idleTtlMillis;
    private final int cap;
    private final LongSupplier clock;
    private final byte[] key = SecureTokens.randomBytes(32);
    // least recently used first; guarded by this. Lock order: state monitor, then the store
    private final Map<String, BrowserState> anonymous = new LinkedHashMap<>(16, 0.75f, true);
    private final Map<String, BrowserState> pending   = new LinkedHashMap<>(16, 0.75f, true);
    /**
     * Every state somebody still refers to, evicted or not. While a request works with a state, all others get
     * the same object, so a logout always reaches the generation and the pre-auth that request will check.
     */
    private final Map<String, LiveRef>      live      = new HashMap<>();
    private final ReferenceQueue<BrowserState> collected = new ReferenceQueue<>();

    public BrowserStateStore(long aIdleTtlMillis, int aCap, LongSupplier aClock) {
        idleTtlMillis = aIdleTtlMillis;
        cap = aCap;
        clock = aClock;
    }

    /**
     * Returns the state for a known binding or creates a new one.
     */
    public synchronized BrowserState getOrCreate(String aBinding) {
        Optional<BrowserState> existing = get(aBinding);
        if (existing.isPresent()) {
            return existing.get();
        }
        long now = clock.getAsLong();
        String random = SecureTokens.random();
        return add(random + "." + SecureTokens.hmac(key, "binding:" + random), now);
    }

    private BrowserState add(String aBinding, long aNow) {
        BrowserState state = new BrowserState(aBinding, SecureTokens.hmac(key, "csrf:" + aBinding), aNow);
        for (LiveRef ref = (LiveRef) collected.poll(); ref != null; ref = (LiveRef) collected.poll()) {
            live.remove(ref.binding, ref);
        }
        live.put(aBinding, new LiveRef(state, collected));
        put(anonymous, state, aNow);
        return state;
    }

    private boolean isGenuine(String aBinding) {
        int dot = aBinding.indexOf('.');
        return dot >= 0 && SecureTokens.constantTimeEquals(SecureTokens.hmac(key, "binding:" + aBinding.substring(0, dot)), aBinding.substring(dot + 1));
    }

    public synchronized Optional<BrowserState> get(String aBinding) {
        if (aBinding == null) {
            return Optional.empty();
        }
        long now = clock.getAsLong();
        BrowserState state = pending.get(aBinding);
        if (state == null) {
            state = anonymous.get(aBinding);
        }
        if (state == null) {
            // evicted, but a request still works with it
            LiveRef ref = live.get(aBinding);
            state = ref == null ? null : ref.get();
            if (state != null) {
                put(state.preAuth != null ? pending : anonymous, state, now);
            }
        }
        if (state != null) {
            state.lastSeen = now;
            return Optional.of(state);
        }
        return isGenuine(aBinding) ? Optional.of(add(aBinding, now)) : Optional.empty();
    }

    /** From now on anonymous traffic cannot evict the state. */
    synchronized void markPending(BrowserState aState) {
        anonymous.remove(aState.binding);
        put(pending, aState, clock.getAsLong());
    }

    private void put(Map<String, BrowserState> aStates, BrowserState aState, long aNow) {
        aStates.put(aState.binding, aState);
        Iterator<BrowserState> oldest = aStates.values().iterator();
        while (oldest.hasNext()) {
            BrowserState state = oldest.next();
            if (aNow - state.lastSeen <= idleTtlMillis && aStates.size() <= cap) {
                break;
            }
            oldest.remove();
        }
    }

    public boolean checkCsrf(BrowserState aState, String aToken) {
        return SecureTokens.constantTimeEquals(aState.csrfToken, aToken);
    }

    public void setPreAuth(BrowserState aState, PreAuth aPreAuth) {
        synchronized (aState) {
            markPending(aState);
            aState.preAuth = aPreAuth;
        }
    }

    /** Replaces the pre-auth only if it is still the one with the given id. */
    public boolean updatePreAuth(BrowserState aState, String aPreauthId, UnaryOperator<PreAuth> aUpdate) {
        synchronized (aState) {
            PreAuth current = aState.preAuth;
            if (current == null || !current.preauthId().equals(aPreauthId)) {
                return false;
            }
            aState.preAuth = aUpdate.apply(current);
            return true;
        }
    }

    public void clearPreAuth(BrowserState aState, String aPreauthId) {
        synchronized (aState) {
            PreAuth current = aState.preAuth;
            if (current != null && (aPreauthId == null || current.preauthId().equals(aPreauthId))) {
                aState.preAuth = null;
            }
        }
    }

    /** Must be called holding the state monitor. */
    void loggedOut(BrowserState aState, long aSequence) {
        aState.generation = aSequence;
    }

    public void clearPreAuthForLogin(String aLoginName) {
        clearPreAuthIf(pre -> LoginNames.same(aLoginName, pre.loginName()));
    }

    public void clearPreAuthIf(java.util.function.Predicate<PreAuth> aPredicate) {
        // evicted states included; copied, because the state monitor is taken before the store
        List<BrowserState> snapshot;
        synchronized (this) {
            snapshot = live.values().stream().map(LiveRef::get).filter(Objects::nonNull).toList();
        }
        for (BrowserState state : snapshot) {
            synchronized (state) {
                PreAuth current = state.preAuth;
                if (current != null && aPredicate.test(current)) {
                    state.preAuth = null;
                }
            }
        }
    }

    public void clearPreAuthForUser(String aUid) {
        clearPreAuthIf(pre -> Uids.same(pre.uid(), aUid));
    }

    synchronized int size() {
        return anonymous.size() + pending.size();
    }
}
