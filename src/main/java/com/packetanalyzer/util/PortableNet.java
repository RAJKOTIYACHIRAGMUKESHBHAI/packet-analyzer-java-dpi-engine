package com.packetanalyzer.util;

public final class PortableNet {
    private PortableNet() {
    }

    public static short swapBytes16(short value) {
        int v = value & 0xFFFF;
        return (short) (((v & 0xFF00) >>> 8) | ((v & 0x00FF) << 8));
    }

    public static int swapBytes32(int value) {
        return ((value & 0xFF000000) >>> 24)
                | ((value & 0x00FF0000) >>> 8)
                | ((value & 0x0000FF00) << 8)
                | ((value & 0x000000FF) << 24);
    }

    public static boolean isLittleEndian() {
        return java.nio.ByteOrder.nativeOrder() == java.nio.ByteOrder.LITTLE_ENDIAN;
    }

    public static int netToHost16(int netValue) {
        if (isLittleEndian()) {
            return swapBytes16((short) netValue) & 0xFFFF;
        }
        return netValue & 0xFFFF;
    }

    public static long netToHost32(long netValue) {
        if (isLittleEndian()) {
            return swapBytes32((int) netValue) & 0xFFFF_FFFFL;
        }
        return netValue & 0xFFFF_FFFFL;
    }

    public static int hostToNet16(int hostValue) {
        return netToHost16(hostValue);
    }

    public static long hostToNet32(long hostValue) {
        return netToHost32(hostValue);
    }
}