package org.jemule.network;

import org.jemule.config.NatTraversalConfig;
import org.jemule.config.ServerConfig;
import org.jemule.core.ClientFactory;
import org.jemule.core.ClientState;
import org.jemule.core.FileIndex;
import org.jemule.network.handler.LoginHandler;
import org.jemule.protocol.OpCode;
import org.jemule.protocol.Tag;
import org.jemule.security.UdpObfuscation;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.jemule.network.EmuleTestSupport.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The announcement of the IPv6 extension of the LowID hole punch (#157) and of the cross-server callback over IPv6
 * (#158): when ST_IPV6 and ST_NATT_IPV6 are sent and with which bits, and the status answers over IPv6, keyed by /64.
 */
class NattIpv6AnnounceTest {

    static final String ADDRESS = "2001:db8:1:2::3";
    static final String ADDRESS_HEX = "20010db8000100020000000000000003";
    static final int PORT = NatKeepaliveTokenTest.BASE.port();
    static final Set<Integer> ALL_PORTS = Set.of(PORT, PORT + 4, PORT + 12, PORT + 14);
    static final NatTraversalConfig ON = new NatTraversalConfig(true, true, true, false, ADDRESS);

    Server server;

    @AfterEach
    void tearDown() {
        if (server != null) server.stop();
    }

    static int features(NatTraversalConfig nat, Set<Integer> ipv6Ports) {
        return Server.nattIpv6Features(nat, PORT, ipv6Ports);
    }

    @Test
    void theExtensionNeedsItsOptionsAndAnAddress() {
        assertEquals(0x03, features(ON, ALL_PORTS));
        assertEquals(0, features(new NatTraversalConfig(false, true, true, false, ADDRESS), ALL_PORTS), "natCallback");
        assertEquals(0, features(new NatTraversalConfig(true, false, true, false, ADDRESS), ALL_PORTS), "natCallbackToken");
        assertEquals(0, features(new NatTraversalConfig(true, true, false, false, ADDRESS), ALL_PORTS), "natHolePunch");
        assertEquals(0, features(new NatTraversalConfig(true, true, true, false, ""), ALL_PORTS), "publicIpv6");
        assertEquals(0, features(new NatTraversalConfig(true, true, true, false, "fe80::1"), ALL_PORTS), "link-local");
    }

    @Test
    void theBitsFollowThePortsBoundOnIpv6() {
        assertEquals(0, features(ON, Set.of()));
        assertEquals(0, features(ON, Set.of(PORT, PORT + 12, PORT + 14)), "0x9F goes to TCP + 4");
        assertEquals(0x01, features(ON, Set.of(PORT + 4)));
        assertEquals(0x01, features(ON, Set.of(PORT + 4, PORT + 12)), "both obfuscated ports, or none");
        assertEquals(0x01, features(ON, Set.of(PORT + 4, PORT + 14)));
        assertEquals(0x03, features(ON, Set.of(PORT + 4, PORT + 12, PORT + 14)));
    }

    @Test
    void theCrossServerBitNeedsTheObfuscatedPortsAndItsOption() {
        NatTraversalConfig foreign = new NatTraversalConfig(true, true, true, true, ADDRESS);
        assertEquals(0x07, features(foreign, ALL_PORTS));
        assertEquals(0x01, features(foreign, Set.of(PORT + 4, PORT + 12)));
        assertEquals(0x01, features(foreign, Set.of(PORT + 4, PORT + 14)));
        assertEquals(0, features(foreign, Set.of(PORT + 12, PORT + 14)));
        assertEquals(0, features(new NatTraversalConfig(true, false, true, true, ADDRESS), ALL_PORTS));
        assertEquals(0, features(new NatTraversalConfig(true, true, false, true, ADDRESS), ALL_PORTS));
        assertEquals(0, features(new NatTraversalConfig(false, true, true, true, ADDRESS), ALL_PORTS));
        assertEquals(0, features(new NatTraversalConfig(true, true, true, true, ""), ALL_PORTS));
    }

    /** OP_SERVER_DESC_REQ from an IPv6 client. */
    byte[] description(int challenge) throws Exception {
        byte[] request = ByteBuffer.allocate(6).order(ByteOrder.LITTLE_ENDIAN)
                .put((byte) 0xE3).put((byte) 0xA2).putInt(challenge).array();
        byte[] answer = exchange(request, PORT + 4, "2001:db8:7:8::1");
        assertEquals((byte) 0xA3, answer[1]);
        return answer;
    }

    @Test
    void theNewFormatDescriptionOffersTheCrossServerCallbackOnly() throws Exception {
        int newFormat = 0x1234F0FF, oldFormat = 0x12345678;
        // The same UDP flags on both sides: only the address changes
        server = new Server(editable(new NatTraversalConfig(true, true, true, true)), new ClientFactory());
        server.ipv6UdpPorts.addAll(ALL_PORTS);
        byte[] off = description(newFormat), offOld = description(oldFormat);

        assertTrue(server.updateConfig(Map.of("publicIpv6", ADDRESS)).success());
        assertArrayEquals(withTags(off, 2 + 4, 2, "81ae" + ADDRESS_HEX + "89a707"), description(newFormat));
        assertArrayEquals(offOld, description(oldFormat), "the old format has no tags");

        server.ipv6UdpPorts.remove(PORT + 14);
        assertEquals(0x01, server.nattIpv6Features());
        assertArrayEquals(off, description(newFormat), "bit 0x01 alone: OP_SERVERIDENT only");
        server.ipv6UdpPorts.add(PORT + 14);

        assertTrue(server.updateConfig(Map.of("natCallbackCrossServer", "false")).success());
        assertEquals(0x03, server.nattIpv6Features());
        byte[] withoutForeign = description(newFormat);
        assertTrue(server.updateConfig(Map.of("publicIpv6", "")).success());
        assertArrayEquals(description(newFormat), withoutForeign, "natCallbackCrossServer off");
    }

    @Test
    void serverIdentCarriesTheCrossServerBit() throws Exception {
        ServerConfig config = editable(new NatTraversalConfig(true, true, true, true, ADDRESS));
        server = new Server(config, new ClientFactory());
        server.ipv6UdpPorts.addAll(ALL_PORTS);
        List<Tag> tags = identTags(login(context(config), EMULE_DEFAULT_SRVCAPS | ClientState.SRVCAP_NATTRAVERSAL));
        assertEquals(0x07, NatKeepaliveTokenTest.tag(tags, Tag.NAME_NATT_IPV6).unsignedValue());
    }

    /** The configuration of the other NAT tests with its null paths made empty, so that updateConfig can edit it. */
    static ServerConfig editable(NatTraversalConfig nat) {
        java.util.Properties props = new java.util.Properties();
        NatKeepaliveTokenTest.BASE.withNatTraversal(nat).toProperties()
                .forEach((key, value) -> props.setProperty(key, value == null ? "" : value));
        return ServerConfig.fromProperties(props);
    }

    /** A context on {@link #server}, whose options are read there as for a real connection. */
    FakeContext context(ServerConfig config) {
        Server s = server;
        FakeContext ctx = new FakeContext(new DummySocket(InetAddress.getLoopbackAddress(), 51000), config,
                s.getClientRegistry(), new FileIndex(null)) {
            @Override public Server getServer() { return s; }
        };
        ctx.setNatCallbackService(s.getNatCallbackService());
        return ctx;
    }

    /** Logs a client in and returns its OP_SERVERIDENT. */
    static byte[] login(FakeContext ctx, int caps) throws Exception {
        byte[] userHash = new byte[16];
        Arrays.fill(userHash, (byte) 0x21);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        new LoginHandler().handleLogin(ctx, new Packet(Packet.PROTOCOL_ED2K, OpCode.LOGIN_REQUEST.value,
                loginRequest(userHash, 0, "natt6", caps)), out);
        ByteArrayInputStream in = new ByteArrayInputStream(out.toByteArray());
        while (in.available() > 0) {
            Packet p = Packet.read(in, 65536);
            if (p.opcode() == OpCode.SERVER_IDENT.value) return p.data();
        }
        throw new AssertionError("no OP_SERVERIDENT");
    }

    static List<Tag> identTags(byte[] ident) {
        ByteBuffer b = ByteBuffer.wrap(ident).order(ByteOrder.LITTLE_ENDIAN);
        b.position(16 + 4 + 2); // <hash 16><IP 4><port 2><tags>
        return Tag.readList(b);
    }

    /** {@code packet} with {@code added} (hexadecimal, {@code count} tags) at its end, the tag count at {@code countAt}. */
    static byte[] withTags(byte[] packet, int countAt, int count, String added) {
        byte[] extra = HexFormat.of().parseHex(added);
        ByteBuffer b = ByteBuffer.allocate(packet.length + extra.length).order(ByteOrder.LITTLE_ENDIAN);
        b.put(packet).put(extra);
        b.putInt(countAt, b.getInt(countAt) + count);
        return b.array();
    }

    @Test
    void serverIdentCarriesTheTwoTagsToAClientWithATokenOnly() throws Exception {
        ServerConfig config = editable(new NatTraversalConfig(true, true, true));
        server = new Server(config, new ClientFactory());
        server.ipv6UdpPorts.addAll(ALL_PORTS);
        FakeContext ctx = context(config);
        List<Tag> offTags = identTags(login(ctx, EMULE_DEFAULT_SRVCAPS | ClientState.SRVCAP_NATTRAVERSAL));
        assertNotNull(NatKeepaliveTokenTest.tag(offTags, Tag.NAME_NATT_TOKEN));
        assertNull(NatKeepaliveTokenTest.tag(offTags, Tag.NAME_NATT_IPV6), "publicIpv6 empty");
        assertNull(NatKeepaliveTokenTest.tag(offTags, Tag.NAME_IPV6));
        byte[] off = LoginHandler.serverIdent(ctx).data();

        // Without restart; the same session's OP_SERVERIDENT, sent again, only has the two tags more
        assertTrue(server.updateConfig(Map.of("publicIpv6", ADDRESS)).success());
        byte[] on = LoginHandler.serverIdent(ctx).data();
        assertArrayEquals(withTags(off, 16 + 4 + 2, 2, "81ae" + ADDRESS_HEX + "89a703"), on);

        // One missing part: byte-identical to a server without the extension
        server.ipv6UdpPorts.remove(PORT + 4);
        assertArrayEquals(off, LoginHandler.serverIdent(ctx).data(), "TCP + 4 not bound on IPv6");
        server.ipv6UdpPorts.add(PORT + 4);
        assertTrue(server.updateConfig(Map.of("natHolePunch", "false")).success());
        assertArrayEquals(off, LoginHandler.serverIdent(ctx).data(), "natHolePunch off");
        assertTrue(server.updateConfig(Map.of("natHolePunch", "true")).success());
        assertArrayEquals(on, LoginHandler.serverIdent(ctx).data());

        // At login too
        List<Tag> tags = identTags(login(context(config), EMULE_DEFAULT_SRVCAPS | ClientState.SRVCAP_NATTRAVERSAL));
        assertArrayEquals(HexFormat.of().parseHex(ADDRESS_HEX),
                (byte[]) NatKeepaliveTokenTest.tag(tags, Tag.NAME_IPV6).value());
        assertEquals(0x03, NatKeepaliveTokenTest.tag(tags, Tag.NAME_NATT_IPV6).unsignedValue());

        // A client without a token gets none of the four tags
        List<Tag> noToken = identTags(login(context(config), EMULE_DEFAULT_SRVCAPS));
        for (String name : List.of(Tag.NAME_NATT_TOKEN, Tag.NAME_NATT_PROOF, Tag.NAME_IPV6, Tag.NAME_NATT_IPV6)) {
            assertNull(NatKeepaliveTokenTest.tag(noToken, name));
        }
    }

    /** An IPv6 0x9F counts only while the extension is offered: without it no 0x61 can ever carry an IPv6 endpoint. */
    @Test
    void anIpv6KeepaliveIsIgnoredWhileTheExtensionIsNotOffered() throws Exception {
        ServerConfig config = editable(new NatTraversalConfig(true, true, true));
        server = new Server(config, new ClientFactory());
        server.ipv6UdpPorts.addAll(ALL_PORTS);
        FakeContext ctx = context(config);
        List<Tag> tags = identTags(login(ctx, EMULE_DEFAULT_SRVCAPS | ClientState.SRVCAP_NATTRAVERSAL));
        byte[] token = (byte[]) NatKeepaliveTokenTest.tag(tags, Tag.NAME_NATT_TOKEN).value();

        keepalive6(ctx.getState().userHash(), token, 1);
        assertEquals(0L, server.getNatCallbackService().stats().get("ipv6Endpoints"), "publicIpv6 empty");

        assertTrue(server.updateConfig(Map.of("publicIpv6", ADDRESS)).success());
        keepalive6(ctx.getState().userHash(), token, 2);
        assertEquals(1L, server.getNatCallbackService().stats().get("ipv6Endpoints"));
    }

    void keepalive6(byte[] userHash, byte[] token, int counter) throws Exception {
        byte[] signed = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN).put(userHash).putInt(counter).array();
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new javax.crypto.spec.SecretKeySpec(token, "HmacSHA256"));
        byte[] datagram = ByteBuffer.allocate(2 + 36).put(Packet.PROTOCOL_ED2K)
                .put(org.jemule.network.natt.NatOpcodes.OP_NATT_KEEPALIVE).put(signed).put(mac.doFinal(signed), 0, 16).array();
        var m = Server.class.getDeclaredMethod("handleUdp", DatagramSocket.class, DatagramPacket.class);
        m.setAccessible(true);
        m.invoke(server, new SourcesCompatibilityTest.CapturingDatagramSocket(),
                new DatagramPacket(datagram, datagram.length, InetAddress.getByName("2001:db8:7:8::1"), 40000));
    }

    /** A datagram from {@code from} to the server's UDP port {@code localPort}, and its one answer, sent back there. */
    byte[] exchange(byte[] request, int localPort, String from) throws Exception {
        SourcesCompatibilityTest.CapturingDatagramSocket cds = new SourcesCompatibilityTest.CapturingDatagramSocket() {
            @Override public int getLocalPort() { return localPort; }
        };
        var m = Server.class.getDeclaredMethod("handleUdp", DatagramSocket.class, DatagramPacket.class);
        m.setAccessible(true);
        m.invoke(server, cds, new DatagramPacket(request, request.length, InetAddress.getByName(from), 40000));
        assertEquals(1, cds.sent.size(), "one answer expected");
        assertEquals(InetAddress.getByName(from), cds.sent.getFirst().getAddress());
        assertEquals(40000, cds.sent.getFirst().getPort());
        return cds.sent.getFirst().getData();
    }

    static int statusKey(byte[] status) {
        assertEquals((byte) 0x97, status[1]);
        return ByteBuffer.wrap(status, 2 + 36, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
    }

    @Test
    void anIpv6ClientLearnsAndUsesTheKeyOfItsSlash64() throws Exception {
        server = new Server(NatKeepaliveTokenTest.BASE, new ClientFactory());
        int key = UdpObfuscation.serverKeyFor(InetAddress.getByName("2001:db8:7:8::1"));

        assertEquals(key, statusKey(exchange(UdpObfuscationCompatibilityTest.statReq(0x55AA1234), PORT + 4, "2001:db8:7:8::1")));

        byte[] cryptPing = {1, 2, 3, 4, 9, 9, 9};
        byte[] pong = UdpObfuscationCompatibilityTest.clientDecrypt(
                exchange(cryptPing, PORT + 12, "2001:db8:7:8::1"), 0x04030201);
        assertNotNull(pong, "obfuscated with the challenge");
        assertEquals(key, statusKey(pong));

        // From another address of the /64, on both obfuscated ports
        for (int port : new int[]{PORT + 12, PORT + 14}) {
            byte[] answer = exchange(UdpObfuscationCompatibilityTest.clientEncrypt(
                    UdpObfuscationCompatibilityTest.statReq(0x55AA4321), key), port, "2001:db8:7:8:a:b:c:d");
            byte[] plain = UdpObfuscationCompatibilityTest.clientDecrypt(answer, key);
            assertNotNull(plain, "obfuscated with the key of the /64");
            assertEquals(key, statusKey(plain));
        }
    }

    /** The real listeners: the ports are known while they are bound, and a client is answered over IPv6. */
    @Test
    void theListenersAreTrackedWhileTheyAreBoundOnIpv6() throws Exception {
        assumeTrue(ipv6Loopback(), "no IPv6 loopback");
        int port = freePorts();
        server = new Server(NatKeepaliveTokenTest.BASE.withPort(port).withNatTraversal(ON), new ClientFactory());
        assertEquals(0, server.nattIpv6Features(), "nothing bound yet");
        var start = Server.class.getDeclaredMethod("startUdpResponder");
        start.setAccessible(true);
        start.invoke(server);
        long deadline = System.nanoTime() + 10_000_000_000L;
        while (server.ipv6UdpPorts.size() < 4 && System.nanoTime() < deadline) Thread.sleep(20);
        assertEquals(Set.of(port, port + 4, port + 12, port + 14), server.ipv6UdpPorts);
        assertEquals(0x03, server.nattIpv6Features());

        InetAddress loopback = InetAddress.getByName("::1");
        int key = UdpObfuscation.serverKeyFor(loopback);
        try (DatagramSocket client = new DatagramSocket(0, loopback)) {
            client.setSoTimeout(5000);
            for (int to : new int[]{port + 12, port + 14}) {
                byte[] request = UdpObfuscationCompatibilityTest.clientEncrypt(
                        UdpObfuscationCompatibilityTest.statReq(0x55AA0007), key);
                client.send(new DatagramPacket(request, request.length, loopback, to));
                DatagramPacket answer = new DatagramPacket(new byte[2048], 2048);
                client.receive(answer);
                assertEquals(loopback, answer.getAddress());
                assertEquals(to, answer.getPort());
                byte[] plain = UdpObfuscationCompatibilityTest.clientDecrypt(
                        Arrays.copyOf(answer.getData(), answer.getLength()), key);
                assertNotNull(plain);
                assertEquals(key, statusKey(plain));
            }
        }

        server.stop();
        assertEquals(Set.of(), server.ipv6UdpPorts);
        assertEquals(0, server.nattIpv6Features());
    }

    static boolean ipv6Loopback() {
        if (Boolean.getBoolean("java.net.preferIPv4Stack")) return false;
        try (DatagramSocket ignored = new DatagramSocket(0, InetAddress.getByName("::1"))) {
            return true;
        } catch (java.io.IOException e) {
            return false;
        }
    }

    /** A TCP port whose UDP ports + 0, + 4, + 12 and + 14 are free. */
    static int freePorts() throws Exception {
        for (int attempt = 0; attempt < 50; attempt++) {
            int port;
            try (DatagramSocket s = new DatagramSocket()) {
                port = s.getLocalPort();
            }
            if (port > 0xFFFF - 14) continue;
            try (DatagramSocket a = new DatagramSocket(port); DatagramSocket b = new DatagramSocket(port + 4);
                 DatagramSocket c = new DatagramSocket(port + 12); DatagramSocket d = new DatagramSocket(port + 14)) {
                return port;
            } catch (java.io.IOException e) {
                // one is taken: another port
            }
        }
        throw new AssertionError("no free UDP ports");
    }
}
