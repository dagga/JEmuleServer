/*
 * JEmuleServer - An eMule server.
 * Copyright (C) 2026 Nicolas Hernandez (hernicatgmail.com)
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */


package org.jemule.config;

import org.jemule.network.ipv6.Ipv6SourceService;

import java.net.Inet6Address;
import java.util.Properties;

/**
 * Server-coordinated NAT traversal between LowID clients (aMule master a6d6290be0, {@code docs/NAT_T_Protocol.md}).
 * Every part is opt-in and off by default.
 *
 * @param natCallback Lugdunum eserver's LowID-to-LowID NAT callback on this server: clients setting
 *                    {@code SRVCAP_NATTRAVERSAL} (0x1000) in {@code CT_SERVER_FLAGS} get an odd LowID and the 24-byte
 *                    OP_IDCHANGE, and may send UDP 0x9F keepalives and 0xA6 callback requests (key
 *                    {@code natCallback}).
 * @param natCallbackToken Session token for the UDP 0x9F keepalives (ed2k-server 0.9.88): a client that may send them
 *                    gets a random token in OP_SERVERIDENT (0xAC, with 0xA9 = 1), and a 0x9F proven with it counts
 *                    from any address. Needs {@code natCallback} (key {@code natCallbackToken}).
 * @param natHolePunch ed2k-server's LowID hole punch (TCP 0x60 / 0x61 / 0x62, OP_IDCHANGE TCP flag 0x20000) and its
 *                    hole-punch extension (TCP flag 0x100000): a LowID gets the UDP endpoint of another LowID of this
 *                    server and both punch towards each other. Needs {@code natCallback}, whose 0x9F keepalives give
 *                    the endpoints and whose 0x37 wakes an extension target (key {@code natHolePunch}).
 * @param natCallbackCrossServer Cross-server NAT callback (ed2k-server 0.9.86): a client logged in to another server
 *                    may ask, with a server-key obfuscated 0xA6 with requester ID 0, to wake a LowID of this server;
 *                    announced by SRV_UDPFLG_FOREIGN_NAT_CALLBACK (0x100000) in the UDP flags. It needs
 *                    {@code natCallback} (key {@code natCallbackCrossServer}; doc/nat-callback-cross-server.md).
 * @param publicIpv6 This server's public IPv6 address, announced with the IPv6 extension of the hole punch (ST_IPV6 and
 *                    ST_NATT_IPV6, #157). Empty: the extension is off. Kept as written in the configuration, even when
 *                    it is not usable: see {@link #publicIpv6Address()} (key {@code publicIpv6}).
 */
public record NatTraversalConfig(boolean natCallback, boolean natCallbackToken, boolean natHolePunch,
                                 boolean natCallbackCrossServer, String publicIpv6) {

    public static final NatTraversalConfig DEFAULT = new NatTraversalConfig(false, false, false, false);

    public NatTraversalConfig {
        publicIpv6 = publicIpv6 == null ? "" : publicIpv6.trim();
    }

    /** Without a public IPv6 address, so without the IPv6 extension of the hole punch. */
    public NatTraversalConfig(boolean natCallback, boolean natCallbackToken, boolean natHolePunch,
                              boolean natCallbackCrossServer) {
        this(natCallback, natCallbackToken, natHolePunch, natCallbackCrossServer, "");
    }

    /** The callback alone, without the keepalive session token, the hole punch nor the cross-server callback. */
    public NatTraversalConfig(boolean natCallback) {
        this(natCallback, false, false, false);
    }

    /** The callback and its keepalive session token, without the hole punch nor the cross-server callback. */
    public NatTraversalConfig(boolean natCallback, boolean natCallbackToken) {
        this(natCallback, natCallbackToken, false, false);
    }

    /** The callback, its keepalive session token and the hole punch, without the cross-server callback. */
    public NatTraversalConfig(boolean natCallback, boolean natCallbackToken, boolean natHolePunch) {
        this(natCallback, natCallbackToken, natHolePunch, false);
    }

    /** Whether the LowID hole punch runs: natHolePunch, with the natCallback it needs. */
    public boolean holePunch() {
        return natCallback && natHolePunch;
    }

    /** Whether the cross-server callback is taken and announced: it needs the callback itself. */
    public boolean crossServerEnabled() {
        return natCallback && natCallbackCrossServer;
    }

    /** The 16 bytes of {@code publicIpv6}, or null when it is empty or not usable ({@link #parsePublicIpv6}). */
    public byte[] publicIpv6Address() {
        return parsePublicIpv6(publicIpv6);
    }

    /**
     * The 16 bytes of a global unicast IPv6 address, or null for anything else. Only a literal, without brackets nor
     * scope: a name is never looked up, as this is read at each login.
     */
    static byte[] parsePublicIpv6(String text) {
        if (text == null || text.isBlank() || text.indexOf('%') >= 0 || text.indexOf('[') >= 0) return null;
        try {
            byte[] address = Inet6Address.ofLiteral(text.trim()).getAddress();
            return Ipv6SourceService.isGlobalUnicast(address) ? address : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** Creates a NatTraversalConfig from a Properties object, using DEFAULT values for missing keys. */
    public static NatTraversalConfig fromProperties(Properties props) {
        return new NatTraversalConfig(
                Boolean.parseBoolean(props.getProperty("natCallback", String.valueOf(DEFAULT.natCallback())).trim()),
                Boolean.parseBoolean(props.getProperty("natCallbackToken",
                        String.valueOf(DEFAULT.natCallbackToken())).trim()),
                Boolean.parseBoolean(props.getProperty("natHolePunch", String.valueOf(DEFAULT.natHolePunch())).trim()),
                Boolean.parseBoolean(props.getProperty("natCallbackCrossServer",
                        String.valueOf(DEFAULT.natCallbackCrossServer())).trim()),
                props.getProperty("publicIpv6", DEFAULT.publicIpv6())
        );
    }
}
