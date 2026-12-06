package com.QuantumCheck;

import java.time.Clock;
import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import org.springframework.stereotype.Component;

/** One-hour process-local cache for completed domain reports. */
@Component
public class ScanReportCache {
    private static final long TTL_MILLIS = Duration.ofHours(1).toMillis();
    private final ConcurrentMap<String, Entry> entries = new ConcurrentHashMap<>();
    private final Clock clock = Clock.systemUTC();

    public ScanReport.ScanReportResponse get(String hostname) {
        Entry entry = entries.get(hostname);
        if (entry == null) return null;
        if (clock.millis() - entry.createdAt() >= TTL_MILLIS) {
            entries.remove(hostname, entry);
            return null;
        }
        return entry.response();
    }

    public void put(String hostname, ScanReport.ScanReportResponse response) {
        entries.put(hostname, new Entry(clock.millis(), response));
        // Bound memory if traffic spans many distinct domains.
        if (entries.size() > 2_000) {
            long cutoff = clock.millis() - TTL_MILLIS;
            entries.entrySet().removeIf(item -> item.getValue().createdAt() < cutoff);
            while (entries.size() > 2_000) {
                String oldest = entries.entrySet().stream().min(java.util.Comparator.comparingLong(e -> e.getValue().createdAt()))
                        .map(java.util.Map.Entry::getKey).orElse(null);
                if (oldest == null) break;
                entries.remove(oldest);
            }
        }
    }

    private record Entry(long createdAt, ScanReport.ScanReportResponse response) { }
}
