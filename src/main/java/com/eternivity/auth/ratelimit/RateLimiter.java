package com.eternivity.auth.ratelimit;

import java.time.Clock;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory sliding-window limit per key. Auth runs as one instance; a restart clears the
 * counts, which only ever loosens the limit for a moment.
 */
public class RateLimiter {

    private static final int MAX_KEYS = 50_000;

    private final int limit;
    private final long windowMillis;
    private final Clock clock;
    private final Map<String, Deque<Long>> hits = new ConcurrentHashMap<>();

    public RateLimiter(int limit, long windowMillis) {
        this(limit, windowMillis, Clock.systemUTC());
    }

    public RateLimiter(int limit, long windowMillis, Clock clock) {
        this.limit = limit;
        this.windowMillis = windowMillis;
        this.clock = clock;
    }

    /** Records one hit for {@code key}; false once the key is over its limit. */
    public boolean tryAcquire(String key) {
        long now = clock.millis();
        Deque<Long> times = window(key, now);
        synchronized (times) {
            if (times.size() >= limit) {
                return false;
            }
            times.addLast(now);
            return true;
        }
    }

    /** Whether {@code key} is over its limit, without recording anything. */
    public boolean isBlocked(String key) {
        long now = clock.millis();
        Deque<Long> times = window(key, now);
        synchronized (times) {
            return times.size() >= limit;
        }
    }

    /** Forgets {@code key}, for example after a successful sign-in. */
    public void reset(String key) {
        hits.remove(key);
    }

    private Deque<Long> window(String key, long now) {
        if (hits.size() > MAX_KEYS) {
            hits.entrySet().removeIf(e -> {
                synchronized (e.getValue()) {
                    Long last = e.getValue().peekLast();
                    return last == null || now - last > windowMillis;
                }
            });
        }
        Deque<Long> times = hits.computeIfAbsent(key, k -> new ArrayDeque<>());
        synchronized (times) {
            while (!times.isEmpty() && now - times.peekFirst() > windowMillis) {
                times.pollFirst();
            }
        }
        return times;
    }
}
