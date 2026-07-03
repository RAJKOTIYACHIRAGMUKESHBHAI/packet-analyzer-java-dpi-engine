package com.packetanalyzer.io;

import java.io.Closeable;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public class PcapReader implements Closeable {
    private static final long PCAP_MAGIC_NATIVE = 0xa1b2c3d4L;
    private static final long PCAP_MAGIC_SWAPPED = 0xd4c3b2a1L;

    private InputStream inputStream;
    private final PcapGlobalHeader globalHeader = new PcapGlobalHeader();
    private boolean needsByteSwap;
    private ByteOrder order = ByteOrder.LITTLE_ENDIAN;

    public boolean open(String filename) {
        close();
        try {
            inputStream = new FileInputStream(filename);
            byte[] headerBytes = readExact(24);
            if (headerBytes == null) {
                close();
                return false;
            }

            long magicLE = ByteBuffer.wrap(headerBytes, 0, 4).order(ByteOrder.LITTLE_ENDIAN).getInt() & 0xFFFF_FFFFL;
            long magicBE = ByteBuffer.wrap(headerBytes, 0, 4).order(ByteOrder.BIG_ENDIAN).getInt() & 0xFFFF_FFFFL;

            if (magicLE == PCAP_MAGIC_NATIVE) {
                order = ByteOrder.LITTLE_ENDIAN;
                parseGlobalHeader(headerBytes, ByteOrder.LITTLE_ENDIAN);
            } else if (magicBE == PCAP_MAGIC_NATIVE) {
                order = ByteOrder.BIG_ENDIAN;
                parseGlobalHeader(headerBytes, ByteOrder.BIG_ENDIAN);
            } else if (magicLE == PCAP_MAGIC_SWAPPED || magicBE == PCAP_MAGIC_SWAPPED) {
                order = magicLE == PCAP_MAGIC_SWAPPED ? ByteOrder.LITTLE_ENDIAN : ByteOrder.BIG_ENDIAN;
                parseGlobalHeader(headerBytes, order);
            } else {
                return false;
            }

            needsByteSwap = false;
            globalHeader.setRawBytes(headerBytes);
            return true;
        } catch (IOException ex) {
            close();
            return false;
        }
    }

    public boolean readNextPacket(RawPacket packet) {
        if (inputStream == null) {
            return false;
        }

        try {
            byte[] headerBytes = readExact(16);
            if (headerBytes == null) {
                return false;
            }

            ByteBuffer headerBuffer = ByteBuffer.wrap(headerBytes).order(order);
            PcapPacketHeader header = new PcapPacketHeader();
            header.setTsSec(Integer.toUnsignedLong(headerBuffer.getInt()));
            header.setTsUsec(Integer.toUnsignedLong(headerBuffer.getInt()));
            long inclLen = Integer.toUnsignedLong(headerBuffer.getInt());
            long origLen = Integer.toUnsignedLong(headerBuffer.getInt());

            if (inclLen > globalHeader.getSnaplen() || inclLen > 65535L) {
                return false;
            }

            byte[] data = readExact((int) inclLen);
            if (data == null) {
                return false;
            }

            header.setInclLen(inclLen);
            header.setOrigLen(origLen);
            packet.setHeader(header);
            packet.setData(data);
            return true;
        } catch (IOException ex) {
            return false;
        }
    }

    public PcapGlobalHeader getGlobalHeader() {
        return globalHeader;
    }

    public boolean isOpen() {
        return inputStream != null;
    }

    public boolean needsByteSwap() {
        return needsByteSwap;
    }

    @Override
    public void close() {
        if (inputStream != null) {
            try {
                inputStream.close();
            } catch (IOException ignored) {
            }
        }
        inputStream = null;
        needsByteSwap = false;
    }

    private void parseGlobalHeader(byte[] bytes, ByteOrder byteOrder) {
        ByteBuffer buffer = ByteBuffer.wrap(bytes).order(byteOrder);
        globalHeader.setMagicNumber(Integer.toUnsignedLong(buffer.getInt()));
        globalHeader.setVersionMajor(Short.toUnsignedInt(buffer.getShort()));
        globalHeader.setVersionMinor(Short.toUnsignedInt(buffer.getShort()));
        globalHeader.setThiszone(buffer.getInt());
        globalHeader.setSigfigs(Integer.toUnsignedLong(buffer.getInt()));
        globalHeader.setSnaplen(Integer.toUnsignedLong(buffer.getInt()));
        globalHeader.setNetwork(Integer.toUnsignedLong(buffer.getInt()));
    }

    private byte[] readExact(int length) throws IOException {
        byte[] buffer = new byte[length];
        int offset = 0;
        while (offset < length) {
            int read = inputStream.read(buffer, offset, length - offset);
            if (read < 0) {
                return null;
            }
            offset += read;
        }
        return buffer;
    }
}