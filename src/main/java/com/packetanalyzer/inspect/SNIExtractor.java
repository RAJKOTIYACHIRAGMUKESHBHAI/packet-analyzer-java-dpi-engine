package com.packetanalyzer.inspect;

import java.nio.charset.StandardCharsets;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

public final class SNIExtractor {
    private static final int CONTENT_TYPE_HANDSHAKE = 0x16;
    private static final int HANDSHAKE_CLIENT_HELLO = 0x01;
    private static final int EXTENSION_SNI = 0x0000;
    private static final int SNI_TYPE_HOSTNAME = 0x00;

    private SNIExtractor() {
    }

    public static Optional<String> extract(byte[] payload, int length) {
        if (!isTLSClientHello(payload, length)) {
            return Optional.empty();
        }

        int offset = 5;
        offset += 4;
        offset += 2;
        offset += 32;
        if (offset >= length) {
            return Optional.empty();
        }

        int sessionIdLength = payload[offset] & 0xFF;
        offset += 1 + sessionIdLength;
        if (offset + 2 > length) {
            return Optional.empty();
        }

        int cipherSuitesLength = readUint16BE(payload, offset);
        offset += 2 + cipherSuitesLength;
        if (offset >= length) {
            return Optional.empty();
        }

        int compressionMethodsLength = payload[offset] & 0xFF;
        offset += 1 + compressionMethodsLength;
        if (offset + 2 > length) {
            return Optional.empty();
        }

        int extensionsLength = readUint16BE(payload, offset);
        offset += 2;
        int extensionsEnd = Math.min(length, offset + extensionsLength);

        while (offset + 4 <= extensionsEnd) {
            int extensionType = readUint16BE(payload, offset);
            int extensionLength = readUint16BE(payload, offset + 2);
            offset += 4;
            if (offset + extensionLength > extensionsEnd) {
                break;
            }
            if (extensionType == EXTENSION_SNI) {
                if (extensionLength < 5) {
                    break;
                }
                int sniListLength = readUint16BE(payload, offset);
                if (sniListLength < 3) {
                    break;
                }
                int sniType = payload[offset + 2] & 0xFF;
                int sniLength = readUint16BE(payload, offset + 3);
                if (sniType != SNI_TYPE_HOSTNAME) {
                    break;
                }
                if (sniLength > extensionLength - 5) {
                    break;
                }
                return Optional.of(new String(payload, offset + 5, sniLength, StandardCharsets.UTF_8));
            }
            offset += extensionLength;
        }

        return Optional.empty();
    }

    public static boolean isTLSClientHello(byte[] payload, int length) {
        if (length < 9) {
            return false;
        }
        if ((payload[0] & 0xFF) != CONTENT_TYPE_HANDSHAKE) {
            return false;
        }
        int version = readUint16BE(payload, 1);
        if (version < 0x0300 || version > 0x0304) {
            return false;
        }
        int recordLength = readUint16BE(payload, 3);
        if (recordLength > length - 5) {
            return false;
        }
        return (payload[5] & 0xFF) == HANDSHAKE_CLIENT_HELLO;
    }

    public static List<Map.Entry<Integer, String>> extractExtensions(byte[] payload, int length) {
        return new ArrayList<>();
    }

    private static int readUint16BE(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }
}