/**
 * Copyright (C) 2026 Iordan Iordanov
 * <p>
 * This is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 * <p>
 * This software is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 * <p>
 * You should have received a copy of the GNU General Public License
 * along with this software; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place - Suite 330, Boston, MA  02111-1307,
 * USA.
 */

package com.iiordanov.bVNC;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;

/**
 * Wake-on-LAN support: builds and sends magic packets, and probes whether the
 * target is already awake by attempting a TCP connection.
 *
 * <p>ICMP echo is not usable from a normal Android app on most devices, so
 * reachability is decided by a TCP connect to the service port instead. A
 * failed probe therefore also covers "host up but service not listening yet",
 * which is harmless: the caller retries and eventually connects anyway.
 */
public final class WakeOnLan {
    private static final String TAG = "WakeOnLan";

    /** Standard WOL port; the magic packet is also accepted on port 7. */
    public static final int DEFAULT_PORT = 9;
    public static final String DEFAULT_BROADCAST = "255.255.255.255";

    private static final int MAC_LENGTH = 6;
    private static final int MAGIC_PACKET_LENGTH = 6 + 16 * MAC_LENGTH;

    private WakeOnLan() {
    }

    /**
     * Parses a MAC address in any of these forms: {@code AA:BB:CC:DD:EE:FF},
     * {@code AA-BB-CC-DD-EE-FF}, {@code aabb.ccdd.eeff}, {@code AABBCCDDEEFF}.
     *
     * @throws IllegalArgumentException when the value cannot be parsed
     */
    public static byte[] parseMac(String mac) {
        if (mac == null) {
            throw new IllegalArgumentException("MAC address is empty");
        }
        String cleaned = mac.trim().replace(":", "").replace("-", "").replace(".", "");
        if (cleaned.length() != MAC_LENGTH * 2) {
            throw new IllegalArgumentException("MAC address must have 12 hex digits");
        }
        byte[] result = new byte[MAC_LENGTH];
        for (int i = 0; i < MAC_LENGTH; i++) {
            int high = Character.digit(cleaned.charAt(i * 2), 16);
            int low = Character.digit(cleaned.charAt(i * 2 + 1), 16);
            if (high < 0 || low < 0) {
                throw new IllegalArgumentException("MAC address contains non hex characters");
            }
            result[i] = (byte) ((high << 4) | low);
        }
        return result;
    }

    public static boolean isValidMac(String mac) {
        try {
            parseMac(mac);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** Builds the 102-byte magic packet: six 0xFF bytes followed by 16 copies of the MAC. */
    public static byte[] buildMagicPacket(byte[] mac) {
        byte[] packet = new byte[MAGIC_PACKET_LENGTH];
        for (int i = 0; i < 6; i++) {
            packet[i] = (byte) 0xFF;
        }
        for (int copy = 0; copy < 16; copy++) {
            System.arraycopy(mac, 0, packet, 6 + copy * MAC_LENGTH, MAC_LENGTH);
        }
        return packet;
    }

    /**
     * Sends one magic packet to the given broadcast address.
     *
     * @param broadcast broadcast or unicast address, null means 255.255.255.255
     * @param port      UDP port, 0 means {@link #DEFAULT_PORT}
     */
    public static void send(String mac, String broadcast, int port) throws IOException {
        byte[] packet = buildMagicPacket(parseMac(mac));
        String target = (broadcast == null || broadcast.trim().isEmpty())
                ? DEFAULT_BROADCAST : broadcast.trim();
        int targetPort = port > 0 ? port : DEFAULT_PORT;

        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setBroadcast(true);
            InetAddress address = InetAddress.getByName(target);
            socket.send(new DatagramPacket(packet, packet.length, address, targetPort));
        }
    }

    /**
     * Returns true when a TCP connection to host:port succeeds within the timeout.
     * The socket is closed immediately; it is only an availability probe.
     */
    public static boolean isReachable(String host, int port, int timeoutMs) {
        if (host == null || host.isEmpty() || port <= 0) {
            return false;
        }
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), timeoutMs);
            return true;
        } catch (IOException | IllegalArgumentException e) {
            return false;
        }
    }
}
