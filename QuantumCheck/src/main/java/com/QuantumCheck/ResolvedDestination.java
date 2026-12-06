package com.QuantumCheck;

import java.net.InetAddress;
import java.util.List;

/** Validated addresses retained in-process for later pinned TLS probes. */
public record ResolvedDestination(String hostname, List<InetAddress> addresses) {
    public ResolvedDestination {
        addresses = List.copyOf(addresses);
    }
}
