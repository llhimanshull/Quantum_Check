package com.QuantumCheck;

import java.net.IDN;
import java.util.Locale;
import java.util.regex.Pattern;

public class HostnameNormalizer {
    private static final Pattern IPV4 = Pattern.compile("[0-9.]+");

    public String normalize(String input) {
        if (input.isEmpty() || !input.equals(input.trim()) || input.contains(":")
                || input.contains("/") || input.contains("\\") || input.contains("@")
                || input.contains("?") || input.contains("#")) {
            throw invalid();
        }

        String hostname = input.endsWith(".") ? input.substring(0, input.length() - 1) : input;
        if (hostname.isEmpty() || IPV4.matcher(hostname).matches()) {
            throw invalid();
        }

        final String ascii;
        try {
            ascii = IDN.toASCII(hostname, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException exception) {
            throw invalid();
        }

        if (ascii.length() > 253) {
            throw invalid();
        }
        for (String label : ascii.split("\\.", -1)) {
            if (label.isEmpty() || label.length() > 63 || label.startsWith("-") || label.endsWith("-")) {
                throw invalid();
            }
        }
        return ascii;
    }

    private IllegalArgumentException invalid() {
        return new IllegalArgumentException("Enter a bare hostname without a URL, path, port, or IP address");
    }
}
