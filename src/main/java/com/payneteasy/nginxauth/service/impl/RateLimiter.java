package com.payneteasy.nginxauth.service.impl;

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
        this.clock = clock;
        this.sleeper = sleeper;
        this.delaySlots = new Semaphore(maxConcurrentDelays);
    }

    public Attempt begin(String ip, String username) {
        long now = clock.getAsLong();
        purgeExpired(now);

        Bucket user = live(userKey(username), now);
        int credFailures = user == null ? 0 : user.failures;
        long credLastFailureAt = user == null ? 0L : user.lastFailureAt;

        Bucket ipBucket = ip == null ? null : live(ipKey(ip), now);
        int ipFailures = ipBucket == null ? 0 : ipBucket.failures;
        long ipLastFailureAt = ipBucket == null ? 0L : ipBucket.lastFailureAt;

        boolean denied = false;
        if (credFailures >= maxFailures && now - credLastFailureAt < lockoutMillis) {
            denied = true;
        }
        if (ipFailures >= ipMaxFailures && now - ipLastFailureAt < lockoutMillis) {
            denied = true;
        }

        long delayMillis = 0L;
        if (!denied && credFailures < maxFailures) {
            delayMillis = delayMillisFor(credFailures);
        }

        return new Attempt(ip, username, denied, delayMillis);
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
        buckets.compute(codeKey(username), (k, bucket) -> {
            if (bucket == null || now - bucket.lastFailureAt >= failureWindowMillis) {
                allowed[0] = true;
                return new Bucket(1, now);
            }
            if (bucket.failures >= maxFailures && now - bucket.lastFailureAt < lockoutMillis) {
                return bucket;
            }
            allowed[0] = true;
            return new Bucket(bucket.failures + 1, now);
        });
        return allowed[0];
    }

    public void codeAccepted(String username) {
        buckets.remove(codeKey(username));
    }

    public final class Attempt {
        private final String ip;
        private final String username;
        private boolean denied;
        private final long delayMillis;

        private Attempt(String ip, String username, boolean denied, long delayMillis) {
            this.ip = ip;
            this.username = username;
            this.denied = denied;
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

        public void failed() {
            recordFailure(ip, username);
        }

        public void succeeded() {
            recordSuccess(username);
        }

        /** The password was right, the verification code was not: only the address is charged here, see {@link #beginCode}. */
        public void codeFailed() {
            recordSuccess(username);
            if (ip != null) {
                bump(ipKey(ip), clock.getAsLong());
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

    private void recordFailure(String ip, String username) {
        long now = clock.getAsLong();
        bump(userKey(username), now);
        if (ip != null) {
            bump(ipKey(ip), now);
        }
    }

    private void recordSuccess(String username) {
        buckets.remove(userKey(username));
    }

    private void bump(String key, long now) {
        buckets.compute(key, (k, bucket) -> {
            if (bucket == null || now - bucket.lastFailureAt >= failureWindowMillis) {
                return new Bucket(1, now);
            }
            return new Bucket(bucket.failures + 1, now);
        });
    }

    private Bucket live(String key, long now) {
        if (key == null) {
            return null;
        }
        Bucket bucket = buckets.get(key);
        if (bucket == null) {
            return null;
        }
        if (now - bucket.lastFailureAt >= failureWindowMillis) {
            buckets.remove(key, bucket);
            return null;
        }
        return bucket;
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
        buckets.entrySet().removeIf(entry -> now - entry.getValue().lastFailureAt >= failureWindowMillis);
    }

    private static String userKey(String username) {
        return "user:" + username;
    }

    private static String codeKey(String username) {
        return "code:" + username;
    }

    private static String ipKey(String ip) {
        return "ip:" + ip;
    }

    private static final class Bucket {
        private final int failures;
        private final long lastFailureAt;

        private Bucket(int failures, long lastFailureAt) {
            this.failures = failures;
            this.lastFailureAt = lastFailureAt;
        }
    }
}
