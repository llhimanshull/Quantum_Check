package com.QuantumCheck;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.List;

public class DestinationResolver {
    private final HostnameNormalizer normalizer;

    public DestinationResolver(HostnameNormalizer normalizer) {
        this.normalizer = normalizer;
    }

    public ResolvedDestination resolve(String input) {
        String hostname = normalizer.normalize(input);
        final List<InetAddress> resolvedAddresses;
        try {
            // This is the only DNS lookup. Later probe code must consume these addresses directly.
            resolvedAddresses = Arrays.stream(InetAddress.getAllByName(hostname)).distinct().toList();
        } catch (UnknownHostException exception) {
            throw new DestinationException("Hostname could not be resolved");
        }

        // DNS64 resolvers synthesize 64:ff9b::/96 AAAA records for IPv4-only hosts.
        // Convert only the standardized /96 prefix to its embedded IPv4 destination;
        // this avoids requiring a NAT64 route in the scanner container.
        List<InetAddress> addresses = new ArrayList<>();
        try {
            for (InetAddress address : resolvedAddresses) {
                if (address instanceof Inet6Address && isWellKnownNat64(address.getAddress())) {
                    byte[] embeddedIpv4 = Arrays.copyOfRange(address.getAddress(), 12, 16);
                    InetAddress mappedAddress = InetAddress.getByAddress(embeddedIpv4);
                    if (!isPublic(mappedAddress)) {
                        throw new DestinationException("Hostname resolves to a non-public or unsafe address");
                    }
                    addresses.add(mappedAddress);
                } else {
                    addresses.add(address);
                }
            }
        } catch (UnknownHostException impossibleLength) {
            throw new DestinationException("Hostname resolves to an invalid address");
        }
        addresses = addresses.stream().distinct().toList();

        if (addresses.isEmpty() || addresses.stream().anyMatch(address -> !isPublic(address))) {
            throw new DestinationException("Hostname resolves to a non-public or unsafe address");
        }
        return new ResolvedDestination(hostname, addresses);
    }

    private boolean isWellKnownNat64(byte[] bytes) {
        return bytes.length == 16
                && (bytes[0] & 255) == 0x00 && (bytes[1] & 255) == 0x64
                && (bytes[2] & 255) == 0xff && (bytes[3] & 255) == 0x9b
                && Arrays.stream(new int[]{4, 5, 6, 7, 8, 9, 10, 11}).allMatch(i -> bytes[i] == 0);
    }

    private boolean isPublic(InetAddress address) {
        if (address.isAnyLocalAddress() || address.isLoopbackAddress() || address.isLinkLocalAddress()
                || address.isSiteLocalAddress() || address.isMulticastAddress()) {
            return false;
        }
        byte[] b = address.getAddress();
        if (address instanceof Inet4Address) {
            int first = b[0] & 255;
            int second = b[1] & 255;
            // Unspecified/current network, RFC1918, carrier-grade NAT, and reserved/multicast space.
            return first != 0 && first != 10 && first != 127 && first < 224
                    && !(first == 100 && second >= 64 && second <= 127)
                    && !(first == 169 && second == 254)
                    && !(first == 172 && second >= 16 && second <= 31)
                    && !(first == 192 && (second == 0 || second == 168))
                    && !(first == 192 && second == 88 && (b[2] & 255) == 99)
                    && !(first == 198 && (second == 18 || second == 19 || second == 51))
                    && !(first == 203 && second == 0 && (b[2] & 255) == 113);
        }
        if (address instanceof Inet6Address) {
            int first = b[0] & 255;
            // Only global-unicast 2000::/3 is permitted; this excludes unique-local,
            // link-local, documentation, benchmarking, transition, and reserved space.
            return (first & 0xe0) == 0x20;
        }
        return false;
    }
}
