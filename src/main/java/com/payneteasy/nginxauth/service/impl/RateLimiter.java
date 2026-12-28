package com.payneteasy.nginxauth.service.impl;

import com.payneteasy.nginxauth.ldap.LoginNames;
import com.payneteasy.nginxauth.util.SettingsManager;

import java.util.Arrays;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.function.LongSupplier;

public class RateLimiter {

    public interface Sleeper {
        void sleep(long millis) throws InterruptedException;
    }

    private static final long PURGE_INTERVAL_MILLIS = 30_000L;

    private static volatile RateLimiter INSTANCE;

    public static RateLimiter getInstance() {
        RateLimiter instance = INSTANCE;
        if (instance == null) {
            synchronized (RateLimiter.class) {
                instance = INSTANCE;
                if (instance == null) {
                    INSTANCE = instance = fromSettings();
                }
            }
        }
        return instance;
    }

    private static RateLimiter fromSettings() {
        return new RateLimiter(
                SettingsManager.getLoginMaxFailures(),
                SettingsManager.getLoginIpMaxFailures(),
                parseDelays(SettingsManager.getLoginDelaysSeconds()),
                SettingsManager.getLoginLockoutSeconds() * 1000L,
                SettingsManager.getLoginFailureWindowSeconds() * 1000L,
                SettingsManager.getLoginMaxConcurrentDelays(),
                System::currentTimeMillis,
                Thread::sleep
        );
    }

    private final int maxFailures;
    private final int ipMaxFailures;
    private final int[] delaysSeconds;
    private final long lockoutMillis;
    private final long failureWindowMillis;
    private final long ipWindowMillis;
    private final LongSupplier clock;
    private final Sleeper sleeper;
    private final Semaphore delaySlots;
    private final ConcurrentHashMap<String, Bucket> buckets = new ConcurrentHashMap<String, Bucket>();
    private volatile long lastPurgeAt;

    RateLimiter(
            int maxFailures,
            int ipMaxFailures,
            int[] delaysSeconds,
            long lockoutMillis,
            long failureWindowMillis,
            int maxConcurrentDelays,
            LongSupplier clock,
            Sleeper sleeper
    ) {
        if (maxFailures < 1) {
            throw new IllegalArgumentException("LOGIN_MAX_FAILURES must be >= 1");
        }
        if (ipMaxFailures < 1) {
            throw new IllegalArgumentException("LOGIN_IP_MAX_FAILURES must be >= 1");
        }
        if (maxConcurrentDelays < 1) {
            throw new IllegalArgumentException("LOGIN_MAX_CONCURRENT_DELAYS must be >= 1");
        }
        this.maxFailures = maxFailures;
        this.ipMaxFailures = ipMaxFailures;
        this.delaysSeconds = Arrays.copyOf(delaysSeconds, delaysSeconds.length);
        this.lockoutMillis = lockoutMillis;
        // a bucket forgotten before its lockout ends would end the lockout
        this.failureWindowMillis = Math.max(failureWindowMillis, lockoutMillis);
        this.ipWindowMillis = failureWindowMillis;
        this.clock = clock;
        this.sleeper = sleeper;
        this.delaySlots = new Semaphore(maxConcurrentDelays);
    }

    /**
     * Reserves an attempt before the password is checked: attempts in progress count against the limit, so parallel
     * guesses cannot outrun the counter. The caller must close the attempt; one that is closed without an outcome
     * (the password was not checked) is not counted.
     */
    public Attempt begin(String ip, String username) {
        long now = clock.getAsLong();
        purgeExpired(now);

        String userKey = userKey(username);
        String ipKey = ip == null ? null : ipKey(ip);
        int failures = reserve(userKey, now);
        if (failures >= 0 && ipKey != null && reserve(ipKey, now) < 0) {
            release(userKey);
            failures = -1;
        }
        boolean denied = failures < 0;
        return new Attempt(userKey, ipKey, denied, denied || failures >= maxFailures ? 0L : delayMillisFor(failures));
    }

    /** @return failures counted so far, or -1 when the attempt is refused */
    private int reserve(String key, long now) {
        int[] failures = {-1};
        buckets.compute(key, (k, stored) -> {
            Bucket bucket = current(k, stored, now);
            int limit = isIp(k) ? ipMaxFailures : maxFailures;
            boolean allowed = bucket.failures < limit
                    ? bucket.failures + bucket.inFlight < limit
                    // after a lockout one attempt per lockout interval
                    : bucket.inFlight == 0 && now - bucket.lastFailureAt >= lockoutMillis;
            if (!allowed) {
                return bucket;
            }
            failures[0] = bucket.failures;
            return bucket.withInFlight(1);
        });
        return failures[0];
    }

    private void release(String key) {
        buckets.computeIfPresent(key, (k, bucket) -> bucket.withInFlight(-1).orNull());
    }

    /** The bucket without failures that no longer matter. */
    private Bucket current(String key, Bucket bucket, long now) {
        if (bucket == null) {
            return Bucket.EMPTY;
        }
        if (bucket.failures == 0 || !isExpired(key, bucket, now)) {
            return bucket;
        }
        return new Bucket(0, 0L, 0L, bucket.inFlight);
    }

    /**
     * A user counter lives until it is idle for the whole window, like the one in LDAP. An address is shared by many
     * people and never becomes idle, so its window is fixed and a lockout starts the count anew.
     */
    private boolean isExpired(String key, Bucket bucket, long now) {
        if (!isIp(key)) {
            return now - bucket.lastFailureAt >= failureWindowMillis;
        }
        return bucket.failures >= ipMaxFailures
                ? now - bucket.lastFailureAt >= lockoutMillis
                : now - bucket.firstFailureAt >= ipWindowMillis;
    }

    /**
     * Counts a verification code attempt before the code is checked, so parallel guesses cannot outrun the
     * counter. Unlike the password counter it survives a successful bind: only {@link #codeAccepted} clears it.
     *
     * @return false when the code must not be checked
     */
    public boolean beginCode(String username) {
        long now = clock.getAsLong();
        boolean[] allowed = new boolean[1];
        buckets.compute(codeKey(username), (k, stored) -> {
            Bucket bucket = current(k, stored, now);
            if (bucket.failures >= maxFailures && now - bucket.lastFailureAt < lockoutMillis) {
                return bucket;
            }
            allowed[0] = true;
            return bucket.withFailure(now);
        });
        return allowed[0];
    }

    public void codeAccepted(String username) {
        buckets.remove(codeKey(username));
    }

    public final class Attempt implements AutoCloseable {
        private final String userKey;
        private final String ipKey;
        private final long delayMillis;
        private boolean denied;
        private boolean reserved;

        private Attempt(String userKey, String ipKey, boolean denied, long delayMillis) {
            this.userKey = userKey;
            this.ipKey = ipKey;
            this.denied = denied;
            this.reserved = !denied;
            this.delayMillis = delayMillis;
        }

        public boolean denied() {
            return denied;
        }

        public long delayMillis() {
            return delayMillis;
        }

        public void awaitDelay() {
            if (denied || delayMillis <= 0L) {
                return;
            }
            if (!delaySlots.tryAcquire()) {
                denied = true;
                return;
            }
            try {
                sleeper.sleep(delayMillis);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                denied = true;
            } finally {
                delaySlots.release();
            }
        }

        /** The first outcome counts; later ones are ignored. */
        public void failed() {
            settle(true, true);
        }

        public void succeeded() {
            settle(false, false);
        }

        /** The password was right, the verification code was not: only the address is charged here, see {@link #beginCode}. */
        public void codeFailed() {
            settle(false, true);
        }

        private void settle(boolean userFailed, boolean ipFailed) {
            if (!reserved) {
                return;
            }
            reserved = false;
            long now = clock.getAsLong();
            buckets.computeIfPresent(userKey, (k, bucket) -> (userFailed
                    ? current(k, bucket, now).withFailure(now)
                    : new Bucket(0, 0L, 0L, bucket.inFlight)).withInFlight(-1).orNull());
            if (ipKey != null) {
                buckets.computeIfPresent(ipKey, (k, bucket) -> {
                    Bucket current = current(k, bucket, now);
                    return (ipFailed ? current.withFailure(now) : current).withInFlight(-1).orNull();
                });
            }
        }

        /** Gives the reservation back when the password was not checked. */
        @Override
        public void close() {
            if (!reserved) {
                return;
            }
            reserved = false;
            release(userKey);
            if (ipKey != null) {
                release(ipKey);
            }
        }
    }

    static int[] parseDelays(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return new int[] { 0 };
        }
        String[] parts = raw.split(",", -1);
        int[] delays = new int[parts.length];
        for (int i = 0; i < parts.length; i++) {
            String part = parts[i].trim();
            if (part.isEmpty()) {
                throw new IllegalArgumentException("LOGIN_DELAYS_SECONDS must be a comma-separated list of non-negative integers");
            }
            final int value;
            try {
                value = Integer.parseInt(part);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("LOGIN_DELAYS_SECONDS must be a comma-separated list of non-negative integers", e);
            }
            if (value < 0) {
                throw new IllegalArgumentException("LOGIN_DELAYS_SECONDS must be a comma-separated list of non-negative integers");
            }
            delays[i] = value;
        }
        return delays;
    }

    int size() {
        return buckets.size();
    }

    private long delayMillisFor(int failures) {
        if (delaysSeconds.length == 0) {
            return 0L;
        }
        int index = Math.min(failures, delaysSeconds.length - 1);
        return delaysSeconds[index] * 1000L;
    }

    private void purgeExpired(long now) {
        if (now - lastPurgeAt < PURGE_INTERVAL_MILLIS) {
            return;
        }
        lastPurgeAt = now;
        for (String key : buckets.keySet()) {
            buckets.computeIfPresent(key, (k, bucket) -> current(k, bucket, now).orNull());
        }
    }

    // spellings LDAP binds to one entry share a counter, whoever calls
    private static String userKey(String username) {
        return "user:" + LoginNames.normalize(username);
    }

    private static String codeKey(String username) {
        return "code:" + LoginNames.normalize(username);
    }

    private static String ipKey(String ip) {
        return IP_PREFIX + ip;
    }

    private static boolean isIp(String key) {
        return key.startsWith(IP_PREFIX);
    }

    private static final String IP_PREFIX = "ip:";

    private static final class Bucket {
        private static final Bucket EMPTY = new Bucket(0, 0L, 0L, 0);

        private final int failures;
        private final long firstFailureAt;
        private final long lastFailureAt;
        private final int inFlight;

        private Bucket(int failures, long firstFailureAt, long lastFailureAt, int inFlight) {
            this.failures = failures;
            this.firstFailureAt = firstFailureAt;
            this.lastFailureAt = lastFailureAt;
            this.inFlight = inFlight;
        }

        private Bucket withFailure(long now) {
            return new Bucket(failures + 1, failures == 0 ? now : firstFailureAt, now, inFlight);
        }

        private Bucket withInFlight(int delta) {
            return new Bucket(failures, firstFailureAt, lastFailureAt, inFlight + delta);
        }

        private Bucket orNull() {
            return failures == 0 && inFlight == 0 ? null : this;
        }
    }
}
