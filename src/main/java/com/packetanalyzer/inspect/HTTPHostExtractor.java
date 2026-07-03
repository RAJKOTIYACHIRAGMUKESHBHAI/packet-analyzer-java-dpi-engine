package com.packetanalyzer.inspect;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

public final class HTTPHostExtractor {
    private HTTPHostExtractor() {
    }

    public static Optional<String> extract(byte[] payload, int length) {
        if (!isHTTPRequest(payload, length)) {
            return Optional.empty();
        }

        for (int i = 0; i + 6 < length; i++) {
            if ((payload[i] == 'H' || payload[i] == 'h')
                    && (payload[i + 1] == 'o' || payload[i + 1] == 'O')
                    && (payload[i + 2] == 's' || payload[i + 2] == 'S')
                    && (payload[i + 3] == 't' || payload[i + 3] == 'T')
                    && payload[i + 4] == ':') {
                int start = i + 5;
                while (start < length && (payload[start] == ' ' || payload[start] == '\t')) {
                    start++;
                }
                int end = start;
                while (end < length && payload[end] != '\r' && payload[end] != '\n') {
                    end++;
                }
                if (end > start) {
                    String host = new String(payload, start, end - start, StandardCharsets.UTF_8);
                    int colonPos = host.indexOf(':');
                    if (colonPos >= 0) {
                        host = host.substring(0, colonPos);
                    }
                    return Optional.of(host);
                }
            }
        }

        return Optional.empty();
    }

    public static boolean isHTTPRequest(byte[] payload, int length) {
        if (length < 4) {
            return false;
        }
        return startsWith(payload, "GET ")
                || startsWith(payload, "POST")
                || startsWith(payload, "PUT ")
                || startsWith(payload, "HEAD")
                || startsWith(payload, "DELE")
                || startsWith(payload, "PATC")
                || startsWith(payload, "OPTI");
    }

    private static boolean startsWith(byte[] payload, String prefix) {
        byte[] bytes = prefix.getBytes(StandardCharsets.US_ASCII);
        if (payload.length < bytes.length) {
            return false;
        }
        for (int i = 0; i < bytes.length; i++) {
            if (payload[i] != bytes[i]) {
                return false;
            }
        }
        return true;
    }
}