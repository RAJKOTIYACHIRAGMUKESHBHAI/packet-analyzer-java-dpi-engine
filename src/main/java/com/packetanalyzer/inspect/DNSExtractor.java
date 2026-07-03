package com.packetanalyzer.inspect;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

public final class DNSExtractor {
    private DNSExtractor() {
    }

    public static boolean isDNSQuery(byte[] payload, int length) {
        if (length < 12) {
            return false;
        }
        int flags = payload[2] & 0xFF;
        if ((flags & 0x80) != 0) {
            return false;
        }
        int qdcount = ((payload[4] & 0xFF) << 8) | (payload[5] & 0xFF);
        return qdcount > 0;
    }

    public static Optional<String> extractQuery(byte[] payload, int length) {
        if (!isDNSQuery(payload, length)) {
            return Optional.empty();
        }
        int offset = 12;
        StringBuilder domain = new StringBuilder();
        while (offset < length) {
            int labelLength = payload[offset] & 0xFF;
            if (labelLength == 0) {
                break;
            }
            if (labelLength > 63) {
                break;
            }
            offset++;
            if (offset + labelLength > length) {
                break;
            }
            if (domain.length() > 0) {
                domain.append('.');
            }
            domain.append(new String(payload, offset, labelLength, StandardCharsets.UTF_8));
            offset += labelLength;
        }
        return domain.length() == 0 ? Optional.empty() : Optional.of(domain.toString());
    }
}