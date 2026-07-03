package com.packetanalyzer.inspect;

import java.util.Optional;

public final class QUICSNIExtractor {
    private QUICSNIExtractor() {
    }

    public static Optional<String> extract(byte[] payload, int length) {
        if (!isQUICInitial(payload, length)) {
            return Optional.empty();
        }
        for (int i = 0; i + 50 < length; i++) {
            if ((payload[i] & 0xFF) == 0x01) {
                int start = Math.max(0, i - 5);
                int adjustedLength = length - start;
                return SNIExtractor.extract(slice(payload, start, adjustedLength), adjustedLength);
            }
        }
        return Optional.empty();
    }

    public static boolean isQUICInitial(byte[] payload, int length) {
        if (length < 5) {
            return false;
        }
        int firstByte = payload[0] & 0xFF;
        return (firstByte & 0x80) != 0;
    }

    private static byte[] slice(byte[] payload, int offset, int length) {
        byte[] result = new byte[length];
        System.arraycopy(payload, offset, result, 0, Math.min(length, payload.length - offset));
        return result;
    }
}