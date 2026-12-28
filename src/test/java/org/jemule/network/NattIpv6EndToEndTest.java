package org.jemule.network;

import org.jemule.config.ServerConfig;
import org.jemule.core.ClientFactory;
import org.jemule.protocol.OpCode;
import org.jemule.protocol.Tag;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * IPv6 extension of the LowID hole punch (JEmuleServer#157) and cross-server NAT callback over IPv6 (#158), end to end:
 * a real server, TCP logins over 127.0.0.1 (or ::1) and UDP over ::1. Written against the wire format of the issues and
 * of ed2k-server's README ("IPv6 UDP hole punch (issue #69)", "Cross-server NAT callback over IPv6 (issue #70)"), not
 * against the server's classes: offsets, opcodes and the proof of the 0x9F are spelt out here.
 * Skipped when the host has no IPv6 loopback or the JVM prefers IPv4.
 */
@Timeout(value = 90, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class NattIpv6EndToEndTest {

    static final String PUBLIC_IPV6 = "2001:db8::1";
    static final byte[] PUBLIC_IPV6_BYTES = HexFormat.of().parseHex("20010db8000000000000000000000001");
    static final long WAIT_MS = 10_000;

    /** NEWTAGS, UNICODE, LARGEFILES and SUPPORTCRYPT; no ZLIB, so that every frame is read as sent. */
    static final int CAPS = 0x0008 | 0x0010 | 0x0100 | 0x0200;
    /** The client UDP port announced in CT_EMULE_UDPPORTS (0xF9), never the source of a datagram here. */
    static final int ANNOUNCED_UDP_PORT = 4672;

    /** Low 16 bits 0xF0FF: asks OP_SERVER_DESC_REQ (0xA2) for the tagged description. */
    static final int NEW_FORMAT_CHALLENGE = 0x1234F0FF;

    static final String ST_IPV6 = "®";
    static final String ST_NATT_IPV6 = "§";
    static final String ST_NATT_TOKEN = "¬";

    static RunningServer shared;
    final List<AutoCloseable> opened = new ArrayList<>();

    @BeforeAll
    static void startServer() throws Exception {
        assumeTrue(!Boolean.getBoolean("java.net.preferIPv4Stack"), "the JVM runs with java.net.preferIPv4Stack");
        try (DatagramSocket probe = new DatagramSocket(new InetSocketAddress(ipv6Loopback(), 0))) {
            assertTrue(probe.isBound());
        } catch (IOException e) {
            assumeTrue(false, "no IPv6 loopback: " + e.getMessage());
        }
        shared = new RunningServer(PUBLIC_IPV6, true);
    }

    @AfterAll
    static void stopServer() {
        if (shared != null) shared.close();
        shared = null;
    }

    @AfterEach
    void closeSockets() throws Exception {
        for (AutoCloseable c : opened.reversed()) c.close();
    }

    // ---- a. announcement ----

    @Test
    void aClientThatMayKeepaliveIsToldTheServersIpv6AndTheExtension() throws Exception {
        for (Client client : List.of(login(shared, CAPS, true), login(shared, CAPS | 0x1000, false))) {
            assertNotNull(client.identTag(ST_NATT_TOKEN), "ST_NATT_TOKEN");
            Tag ipv6 = client.identTag(ST_IPV6);
            assertNotNull(ipv6, "ST_IPV6 (0xAE)");
            assertEquals(Tag.TYPE_HASH, ipv6.type());
            assertArrayEquals(PUBLIC_IPV6_BYTES, (byte[]) ipv6.value());
            Tag extension = client.identTag(ST_NATT_IPV6);
            assertNotNull(extension, "ST_NATT_IPV6 (0xA7)");
            assertEquals(Tag.TYPE_INT8, extension.type(), "u8 bit mask");
            assertEquals(0x07, extension.unsignedValue(),
                    "proof over IPv6, obfuscated UDP over IPv6, cross-server callback over IPv6");
        }
    }

    @Test
    void aClientWithoutATokenGetsNoneOfTheTags() throws Exception {
        Client stock = login(shared, CAPS, false);
        assertNull(stock.identTag(ST_NATT_TOKEN));
        assertNull(stock.identTag(ST_IPV6), "an unsolicited tag makes some mods drop the connection");
        assertNull(stock.identTag(ST_NATT_IPV6), "an unsolicited tag makes some mods drop the connection");
    }

    /** No publicIpv6, or one that is not global unicast: the extension is off, everything stays as before #157. */
    @ParameterizedTest
    @ValueSource(strings = {"", "fd00::1"})
    void withoutAPublicIpv6TheExtensionIsOff(String publicIpv6) throws Exception {
        RunningServer server = open(new RunningServer(publicIpv6, true));
        Client a = login(server, CAPS, true);
        Client b = login(server, CAPS, true);
        for (Client client : List.of(a, b)) {
            assertNotNull(client.identTag(ST_NATT_TOKEN), "the token does not depend on it");
            assertNull(client.identTag(ST_IPV6));
            assertNull(client.identTag(ST_NATT_IPV6));
            prove(client, udp6(server), server.port + 4, 0);
        }
        a.requestPunch(b);
        assertEquals(30, a.awaitInfo().length());
        assertEquals(30, b.awaitInfo().length());

        assertNoIpv6InDescription(udp6(server).description(NEW_FORMAT_CHALLENGE));
        Udp requester = udp6(server);
        b.settle();
        requester.requestForeign(server.port + 12, b.id, 0x01, randomHash(), requester.serverKey());
        assertUnanswered(requester, server.port + 12, b);
    }

    /** The hole punch over IPv6 without the cross-server callback: no bit 0x04, and the description stays as it was. */
    @Test
    void withoutTheCrossServerCallbackOnlyTheHolePunchIsOffered() throws Exception {
        RunningServer server = open(new RunningServer(PUBLIC_IPV6, false));
        Client target = login(server, CAPS | 0x1000 | 0x100000, true);
        assertArrayEquals(PUBLIC_IPV6_BYTES, (byte[]) target.identTag(ST_IPV6).value());
        assertEquals(0x03, target.identTag(ST_NATT_IPV6).unsignedValue());
        assertNoIpv6InDescription(udp6(server).description(NEW_FORMAT_CHALLENGE));

        prove(target, udp6(server), server.port + 4, 0);
        Udp requester = udp6(server);
        requester.requestForeign(server.port + 12, target.id, 0x01, randomHash(), requester.serverKey());
        assertUnanswered(requester, server.port + 12, target);
    }

    // ---- b. server key and proofs over IPv6 ----

    @Test
    void theStatusReplyAndTheCryptPingGiveTheSameKey() throws Exception {
        Udp udp = udp6(shared);
        int key = udp.serverKey();
        assertNotEquals(0, key);
        assertEquals(key, udp.cryptPingKey());

        // The key works both ways on the two obfuscated ports, and does not depend on the source port
        for (int port : new int[]{shared.port + 12, shared.port + 14}) {
            Udp other = udp6(shared);
            other.send(port, UdpObfuscationCompatibilityTest.clientEncrypt(statusRequest(0x55AA0007), key));
            byte[] answer = UdpObfuscationCompatibilityTest.clientDecrypt(other.receive(port, WAIT_MS), key);
            assertNotNull(answer, "answered with the same key on port " + port);
            assertEquals((byte) 0x97, answer[1]);
            assertEquals(key, ByteBuffer.wrap(answer).order(ByteOrder.LITTLE_ENDIAN).getInt(2 + 36));
        }
    }

    /** ed2k-server README, "The NAT-T token and its proof (issue #40)": the test vector. */
    @Test
    void theProofOfThisTestIsTheReferenceOne() throws Exception {
        byte[] token = HexFormat.of().parseHex("000102030405060708090a0b0c0d0e0f");
        byte[] hash = HexFormat.of().parseHex("101112131415161718191a1b1c1d1e1f");
        assertEquals("101112131415161718191a1b1c1d1e1f" + "01000000" + "57f631c901f652e692307db3ea25be83",
                HexFormat.of().formatHex(proof(hash, token, 1)));
    }

    @Test
    void aProofIsTakenOverIpv6OnEachPort() throws Exception {
        Client a = login(shared, CAPS, true);
        Client b = login(shared, CAPS, true);
        prove(a, udp6(shared), shared.port + 4, 0);
        int key = udp6(shared).serverKey();
        // Plain to TCP + 4, then obfuscated to TCP + 12 and TCP + 14: each moves the IPv6 endpoint given to the peer
        int[][] ways = {{4, 0}, {12, key}, {14, key}};
        for (int[] way : ways) {
            Udp udp = udp6(shared);
            prove(b, udp, shared.port + way[0], way[1]);
            a.settle();
            a.requestPunch(b);
            Info info = a.awaitInfo();
            assertEquals(54, info.length(), "after a proof to TCP + " + way[0]);
            assertEndpoint(udp, info);
        }
    }

    @Test
    void onlyANewProofMovesTheIpv6Endpoint() throws Exception {
        Client a = login(shared, CAPS, true);
        Client b = login(shared, CAPS, true);
        prove(a, udp6(shared), shared.port + 4, 0);

        // The user hash alone is believed from the login address only: never over IPv6 here
        Udp stranger = udp6(shared);
        stranger.send(shared.port + 4, datagram(0x9F, b.hash));
        stranger.barrier(shared.port + 4);
        a.requestPunch(b);
        assertEquals(30, a.awaitInfo().length());

        Udp own = udp6(shared);
        byte[] played = proof(b.hash, b.token(), ++b.counter);
        own.send(shared.port + 4, datagram(0x9F, played));
        own.barrier(shared.port + 4);
        // Replayed, then with a wrong mac, from another socket
        stranger.send(shared.port + 4, datagram(0x9F, played));
        byte[] forged = proof(b.hash, b.token(), b.counter + 1);
        forged[35] ^= 1;
        stranger.send(shared.port + 4, datagram(0x9F, forged));
        stranger.barrier(shared.port + 4);

        a.settle();
        a.requestPunch(b);
        Info info = a.awaitInfo();
        assertEquals(54, info.length());
        assertEndpoint(own, info);
    }

    // ---- c. 0x61 ----

    @Test
    void theHolePunchInfoCarriesTheIpv6EndpointsWhenBothProvedOne() throws Exception {
        Client a = login(shared, CAPS, true);
        Client b = login(shared, CAPS | 0x0400, true);
        Udp a6 = udp6(shared);
        Udp b6 = udp6(shared);

        // One proof only: the answer of a server without the extension
        prove(a, a6, shared.port + 4, 0);
        a.requestPunch(b);
        assertEquals(30, a.awaitInfo().length());
        assertEquals(30, b.awaitInfo().length());

        prove(b, b6, shared.port + 4, 0);
        a.settle();
        b.settle();
        a.requestPunch(b);
        Info toA = a.awaitInfo();
        Info toB = b.awaitInfo();
        assertPeer(b, 0x03, toA);
        assertPeer(a, 0x01, toB);
        assertEquals(a.id < b.id ? 0 : 1, toA.role());
        assertEquals(a.id < b.id ? 1 : 0, toB.role());
        assertEndpoint(b6, toA);
        assertEndpoint(a6, toB);
        for (Info info : List.of(toA, toB)) {
            assertEquals(54, info.length());
            assertEquals("7f000001", info.peerIp(), "the IPv4 endpoint is still the login one");
            assertEquals(ANNOUNCED_UDP_PORT, info.peerUdp(), "a proof over IPv6 never moves the IPv4 port");
            assertEquals("00000000", info.ownIp(), "no IPv4 0x9F: zeros, offset 36 does not move");
            assertEquals(0, info.ownUdp());
        }

        // With an IPv4 0x9F as well, the reader's own endpoint is filled in, and its peer gets it
        Udp a4 = udp4(shared);
        prove(a, a4, shared.port + 4, 0);
        a.settle();
        b.settle();
        a.requestPunch(b);
        toA = a.awaitInfo();
        toB = b.awaitInfo();
        assertEquals(54, toA.length());
        assertEquals("7f000001", toA.ownIp());
        assertEquals(a4.localPort(), toA.ownUdp());
        assertEndpoint(b6, toA);
        assertEquals(54, toB.length());
        assertEquals("7f000001", toB.peerIp());
        assertEquals(a4.localPort(), toB.peerUdp());
        assertEquals("00000000", toB.ownIp());
        assertEndpoint(a6, toB);
    }

    /** ed2k-server: a pair logged in over IPv6 has no IPv4 endpoint, and meets over IPv6 instead of 0x62 reason 5. */
    @Test
    void aPairLoggedInOverIpv6MeetsOverIpv6() throws Exception {
        Client a = login(shared, CAPS, true, ipv6Loopback());
        Client b = login(shared, CAPS, true, ipv6Loopback());
        Udp a6 = udp6(shared);
        Udp b6 = udp6(shared);
        a.requestPunch(b);
        byte[] refused = a.await(0x62).data();
        assertEquals(5, refused[4], "no IPv4 endpoint, and no IPv6 one yet");

        prove(a, a6, shared.port + 4, 0);
        prove(b, b6, shared.port + 4, 0);
        a.requestPunch(b);
        Info toA = a.awaitInfo();
        Info toB = b.awaitInfo();
        assertEquals(54, toA.length());
        assertEquals("00000000", toA.peerIp());
        assertPeer(b, 0x01, toA);
        assertEndpoint(b6, toA);
        assertEquals(54, toB.length());
        assertEquals("00000000", toB.peerIp());
        assertPeer(a, 0x01, toB);
        assertEndpoint(a6, toB);
    }

    // ---- d. server description ----

    @Test
    void theNewDescriptionOffersTheCrossServerCallbackOverIpv6() throws Exception {
        for (Udp udp : List.of(udp4(shared), udp6(shared))) {
            byte[] description = udp.description(NEW_FORMAT_CHALLENGE);
            List<Tag> tags = descriptionTags(description);
            Tag ipv6 = tag(tags, ST_IPV6);
            assertNotNull(ipv6, "ST_IPV6 (0xAE)");
            assertEquals(Tag.TYPE_HASH, ipv6.type());
            assertArrayEquals(PUBLIC_IPV6_BYTES, (byte[]) ipv6.value());
            Tag extension = tag(tags, ST_NATT_IPV6);
            assertNotNull(extension, "ST_NATT_IPV6 (0xA7)");
            assertEquals(Tag.TYPE_INT8, extension.type(), "u8 bit mask");
            assertEquals(0x07, extension.unsignedValue());
        }
    }

    /** {@code <name length 2><name><description length 2><description>}, and nothing else. */
    @Test
    void theOldDescriptionIsUnchanged() throws Exception {
        for (Integer challenge : new Integer[]{null, 0x12345678}) {
            ByteBuffer b = ByteBuffer.wrap(udp6(shared).description(challenge)).order(ByteOrder.LITTLE_ENDIAN);
            b.position(2);
            for (int i = 0; i < 2; i++) b.position(b.position() + 2 + Short.toUnsignedInt(b.getShort(b.position())));
            assertEquals(0, b.remaining());
        }
    }

    static List<Tag> descriptionTags(byte[] description) {
        ByteBuffer b = ByteBuffer.wrap(description).order(ByteOrder.LITTLE_ENDIAN);
        assertEquals(NEW_FORMAT_CHALLENGE, b.getInt(2), "challenge echoed");
        b.position(2 + 4);
        return Tag.readList(b);
    }

    static void assertNoIpv6InDescription(byte[] description) {
        List<Tag> tags = descriptionTags(description);
        assertFalse(tags.isEmpty());
        assertNull(tag(tags, ST_IPV6));
        assertNull(tag(tags, ST_NATT_IPV6));
    }

    // ---- e. cross-server callback over IPv6 ----

    /** On each obfuscated port: the target is woken by a 0x61, the requester answered at once, +1.2 s and +3 s. */
    @ParameterizedTest
    @ValueSource(ints = {12, 14})
    void aForeignRequestOverIpv6WakesTheTargetAndIsAnsweredThreeTimes(int portOffset) throws Exception {
        int port = shared.port + portOffset;
        Client target = login(shared, CAPS | 0x0400 | 0x1000 | 0x100000, true);
        Udp target6 = udp6(shared);
        prove(target, target6, shared.port + 4, 0);
        Udp target4 = udp4(shared);
        prove(target, target4, shared.port + 4, 0);
        target.settle();

        Udp requester = udp6(shared);
        int key = requester.serverKey();
        byte[] requesterHash = randomHash();
        requester.requestForeign(port, target.id, 0x01, requesterHash, key);

        // <0 4><0 2><target ID 4><crypt 1><target hash 16><target IPv6 16><target UDP6 2>
        byte[] expected = ByteBuffer.allocate(47).order(ByteOrder.LITTLE_ENDIAN).put((byte) 0xE3).put((byte) 0xA7)
                .putInt(0).putShort((short) 0).putInt((int) target.id).put((byte) 0x83).put(target.hash)
                .put(ipv6Loopback().getAddress()).putShort((short) target6.localPort()).array();
        long[] at = new long[3];
        for (int i = 0; i < at.length; i++) {
            byte[] answer = UdpObfuscationCompatibilityTest.clientDecrypt(requester.receive(port, WAIT_MS), key);
            at[i] = System.nanoTime();
            assertNotNull(answer, "obfuscated with the requester's key");
            assertEquals(HexFormat.of().formatHex(expected), HexFormat.of().formatHex(answer), "copy " + (i + 1));
        }
        // Lower bounds only, with room for a slow machine: the first may be read late
        assertTrue(at[1] - at[0] >= TimeUnit.MILLISECONDS.toNanos(700), "second copy at +1.2 s");
        assertTrue(at[2] - at[0] >= TimeUnit.MILLISECONDS.toNanos(2_300), "third copy at +3 s");

        List<Packet> sent = target.settle();
        assertTrue(sent.stream().noneMatch(p -> p.opcode() == 0x37), "0x37 cannot carry an IPv6 address");
        List<Packet> wakes = sent.stream().filter(p -> p.opcode() == 0x61).toList();
        assertEquals(1, wakes.size(), "woken once, whatever the copies of the answer");
        assertEquals(54, wakes.getFirst().data().length);
        Info wake = Info.read(wakes.getFirst().data());
        assertEquals("00000000", wake.peerIp());
        assertEquals(0, wake.peerTcp());
        assertEquals(0, wake.peerUdp());
        assertArrayEquals(requesterHash, wake.peerHash());
        assertEquals(1, wake.role());
        assertEquals(0xFFFFFFFFL, wake.peerId());
        assertEquals(0x01, wake.peerCrypt());
        assertEquals("7f000001", wake.ownIp(), "the target's own fresh IPv4 0x9F endpoint");
        assertEquals(target4.localPort(), wake.ownUdp());
        assertEndpoint(requester, wake);
    }

    /** The target's own endpoint is zeros without an IPv4 0x9F, and 0x80 needs a side that asks for the crypt layer. */
    @Test
    void aForeignWakeWithoutAnIpv4KeepaliveHasNoOwnEndpoint() throws Exception {
        Client target = login(shared, CAPS, true);
        Udp target6 = udp6(shared);
        prove(target, target6, shared.port + 4, 0);

        Udp requester = udp6(shared);
        int key = requester.serverKey();
        requester.requestForeign(shared.port + 12, target.id, 0x01, randomHash(), key);
        Info wake = target.awaitInfo();
        assertEquals(54, wake.length());
        assertEquals("00000000", wake.ownIp());
        assertEquals(0, wake.ownUdp());
        assertEndpoint(requester, wake);

        byte[] answer = UdpObfuscationCompatibilityTest.clientDecrypt(requester.receive(shared.port + 12, WAIT_MS), key);
        assertNotNull(answer);
        assertEquals(47, answer.length);
        assertEquals(0x01, answer[2 + 10], "the target's crypt options, without 0x80");
    }

    @Test
    void anyOtherForeignRequestGetsNoAnswerAndNoWake() throws Exception {
        Client target = login(shared, CAPS | 0x0400 | 0x1000 | 0x100000, true);
        prove(target, udp6(shared), shared.port + 4, 0);
        Client withoutProof = login(shared, CAPS | 0x0400 | 0x1000 | 0x100000, true);
        prove(withoutProof, udp4(shared), shared.port + 4, 0);
        Udp requester = udp6(shared);
        int key = requester.serverKey();
        int port = shared.port + 12;

        // The hash is required over IPv6, where it is optional over IPv4
        requester.requestForeign(port, target.id, 0x01, null, key);
        assertUnanswered(requester, port, target);
        // One byte short of it
        requester.requestForeign(port, target.id, 0x01, new byte[15], key);
        assertUnanswered(requester, port, target);
        // Plain
        requester.requestForeign(shared.port + 4, target.id, 0x01, randomHash(), 0);
        assertUnanswered(requester, shared.port + 4, target);
        // A target that proved no IPv6 endpoint
        requester.requestForeign(port, withoutProof.id, 0x01, randomHash(), key);
        assertUnanswered(requester, port, withoutProof);
        // A requester that requires the crypt layer, from a target that does not support it
        Client noCrypt = login(shared, CAPS & ~0x0200, true);
        prove(noCrypt, udp6(shared), shared.port + 4, 0);
        requester.requestForeign(port, noCrypt.id, 0x07, randomHash(), key);
        assertUnanswered(requester, port, noCrypt);
    }

    /**
     * Neither an answer nor a wake: the server answers a status request sent after the 0xA6 to the same port, handled
     * in order by one thread, and an OP_GETSERVERLIST of the target sent after that.
     */
    static void assertUnanswered(Udp requester, int port, Client target) throws Exception {
        requester.barrier(port);
        for (Packet p : target.settle()) {
            assertTrue(p.opcode() != 0x61 && p.opcode() != 0x37, "woken by 0x" + Integer.toHexString(p.opcode() & 0xFF));
        }
    }

    static byte[] randomHash() {
        byte[] hash = new byte[16];
        ThreadLocalRandom.current().nextBytes(hash);
        return hash;
    }

    static void assertPeer(Client peer, int crypt, Info info) {
        assertArrayEquals(peer.hash, info.peerHash());
        assertEquals(peer.id, info.peerId());
        assertEquals(crypt, info.peerCrypt());
    }

    static void assertEndpoint(Udp peer, Info info) throws Exception {
        assertArrayEquals(ipv6Loopback().getAddress(), info.peerIp6());
        assertEquals(peer.localPort(), info.peerUdp6());
    }

    // ---- the server ----

    /** A server on free ports, with every NAT traversal option on, its UDP ports answering over IPv6. */
    static final class RunningServer implements AutoCloseable {
        final int port;
        final Server server;
        private volatile Throwable failure;

        RunningServer(String publicIpv6, boolean crossServer) throws Exception {
            port = freePort();
            Properties p = new Properties();
            p.setProperty("port", String.valueOf(port));
            p.setProperty("publicIp", "127.0.0.1");
            p.setProperty("databasePath", "");
            p.setProperty("ipFilterPath", "");
            p.setProperty("adminWebPort", "0");
            p.setProperty("kadEnabled", "false");
            p.setProperty("heartbeatIntervalSeconds", "0");
            p.setProperty("floodMaxRequestsPerSecond", "100000");
            p.setProperty("natCallback", "true");
            p.setProperty("natCallbackToken", "true");
            p.setProperty("natHolePunch", "true");
            p.setProperty("natCallbackCrossServer", String.valueOf(crossServer));
            p.setProperty("publicIpv6", publicIpv6);
            server = new Server(ServerConfig.fromProperties(p), new ClientFactory());
            Thread thread = new Thread(() -> {
                try {
                    server.start();
                } catch (Throwable e) {
                    failure = e;
                }
            }, "natt-ipv6-server");
            thread.setDaemon(true);
            thread.start();
            try {
                awaitUdp();
            } catch (Throwable e) {
                close();
                throw e;
            }
        }

        /** The announcement depends on the UDP ports, bound after the TCP one: waits until each answers over IPv6. */
        private void awaitUdp() throws Exception {
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
            for (int offset : new int[]{4, 12, 14}) {
                try (Udp udp = new Udp(this, ipv6Loopback())) {
                    while (true) {
                        if (failure != null) throw new IllegalStateException("server not started", failure);
                        udp.send(port + offset, statusRequest(0x55AA0001));
                        if (udp.poll(port + offset, 200) != null) break;
                        assertTrue(System.nanoTime() < deadline, "no UDP answer over IPv6 on TCP + " + offset);
                    }
                }
            }
        }

        @Override
        public void close() {
            server.stop();
        }

        /** A TCP port whose UDP ports (+0, +4, +12, +14) are free too, on the IPv6 wildcard as the server binds them. */
        private static int freePort() throws Exception {
            InetAddress any = InetAddress.getByName("::");
            for (int attempt = 0; attempt < 100; attempt++) {
                List<AutoCloseable> held = new ArrayList<>();
                try {
                    ServerSocket tcp = new ServerSocket();
                    held.add(tcp);
                    tcp.bind(new InetSocketAddress(any, 0));
                    int port = tcp.getLocalPort();
                    if (port > 0xFFFF - 14) continue;
                    for (int offset : new int[]{0, 4, 12, 14}) {
                        held.add(new DatagramSocket(new InetSocketAddress(any, port + offset)));
                    }
                    return port;
                } catch (IOException e) {
                    // One of them is taken: another port
                } finally {
                    for (AutoCloseable c : held) c.close();
                }
            }
            throw new IOException("no free port range");
        }
    }

    static Tag tag(List<Tag> tags, String name) {
        return tags.stream().filter(t -> t.name().equals(name)).findFirst().orElse(null);
    }

    <T extends AutoCloseable> T open(T resource) {
        opened.add(resource);
        return resource;
    }

    static InetAddress ipv6Loopback() throws IOException {
        return InetAddress.getByName("::1");
    }

    // ---- TCP side of a client ----

    Client login(RunningServer server, int caps, boolean udpPorts) throws Exception {
        return login(server, caps, udpPorts, InetAddress.getByName("127.0.0.1"));
    }

    /** Logs a new client in: a LowID, since it announces no TCP port. {@code udpPorts}: with CT_EMULE_UDPPORTS (0xF9). */
    Client login(RunningServer server, int caps, boolean udpPorts, InetAddress address) throws Exception {
        return open(new Client(server, caps, udpPorts, address));
    }

    static final class Client implements AutoCloseable {
        final byte[] hash = new byte[16];
        final long id;
        final List<Tag> identTags;
        /** Counter of the proofs, shared by IPv4 and IPv6. */
        int counter;
        private final Socket socket;
        private final BlockingQueue<Packet> received = new LinkedBlockingQueue<>();

        Client(RunningServer server, int caps, boolean udpPorts, InetAddress address) throws Exception {
            ThreadLocalRandom.current().nextBytes(hash);
            socket = new Socket(address, server.port);
            Thread reader = new Thread(() -> {
                try {
                    while (true) received.add(Packet.read(socket.getInputStream(), 1 << 20));
                } catch (IOException e) {
                    // Closed: whoever waits for a packet times out
                }
            }, "natt-ipv6-client");
            reader.setDaemon(true);
            reader.start();

            byte[] request = EmuleTestSupport.loginRequest(hash, 0, "natt6", caps);
            if (udpPorts) {
                ByteBuffer b = ByteBuffer.allocate(request.length + 8).order(ByteOrder.LITTLE_ENDIAN).put(request);
                b.putInt(16 + 4 + 2, 5); // tag count
                b.put((byte) 0x03).putShort((short) 1).put((byte) 0xF9).putInt(ANNOUNCED_UDP_PORT);
                request = b.array();
            }
            send(OpCode.LOGIN_REQUEST.value & 0xFF, request);
            ByteBuffer ident = ByteBuffer.wrap(await(OpCode.SERVER_IDENT.value & 0xFF).data())
                    .order(ByteOrder.LITTLE_ENDIAN);
            ident.position(16 + 4 + 2); // <hash 16><IP 4><port 2><tags>
            identTags = Tag.readList(ident);
            id = Integer.toUnsignedLong(ByteBuffer.wrap(await(OpCode.ID_CHANGE.value & 0xFF).data())
                    .order(ByteOrder.LITTLE_ENDIAN).getInt());
            assertTrue(id > 0 && id <= 0xFFFFFF, "a LowID");
        }

        Tag identTag(String name) {
            return tag(identTags, name);
        }

        byte[] token() {
            return (byte[]) identTag(ST_NATT_TOKEN).value();
        }

        void send(int opcode, byte[] payload) throws IOException {
            new Packet(Packet.PROTOCOL_ED2K, (byte) opcode, payload).write(socket.getOutputStream(), false);
        }

        /** The next packet with this opcode; the ones before it are dropped. */
        Packet await(int opcode) throws InterruptedException {
            return awaitAny(p -> p.opcode() == (byte) opcode, "0x" + Integer.toHexString(opcode));
        }

        Packet awaitAny(Predicate<Packet> wanted, String what) throws InterruptedException {
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(WAIT_MS);
            while (true) {
                Packet p = received.poll(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                assertNotNull(p, "no " + what + " over TCP");
                if (wanted.test(p)) return p;
            }
        }

        /**
         * Reads all that the server wrote before it answers an OP_GETSERVERLIST: the 0x61 read afterwards is one built
         * after this call, not a resend from an earlier request.
         *
         * @return what was read
         */
        List<Packet> settle() throws Exception {
            send(OpCode.GET_SERVER_LIST.value & 0xFF, new byte[0]);
            List<Packet> before = new ArrayList<>();
            awaitAny(p -> {
                if (p.opcode() == OpCode.SERVER_LIST.value) return true;
                before.add(p);
                return false;
            }, "OP_SERVERLIST");
            return before;
        }

        /** TCP 0x60 {@code <target ID 4><own UDP port 2>}. */
        void requestPunch(Client target) throws IOException {
            send(0x60, ByteBuffer.allocate(6).order(ByteOrder.LITTLE_ENDIAN).putInt((int) target.id)
                    .putShort((short) ANNOUNCED_UDP_PORT).array());
        }

        Info awaitInfo() throws InterruptedException {
            return Info.read(await(0x61).data());
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    /**
     * OP_LOWID_HOLEPUNCH_INFO (0x61): {@code <peer IP 4><peer TCP 2><peer UDP 2><peer hash 16><role 1><peer ID 4>
     * <peer crypt 1>} (30), {@code <own IP 4><own UDP 2>} (36), {@code <peer IPv6 16><peer UDP6 2>} (54). IPv4 addresses
     * as hexadecimal in network order.
     */
    record Info(int length, String peerIp, int peerTcp, int peerUdp, byte[] peerHash, int role, long peerId,
                int peerCrypt, String ownIp, int ownUdp, byte[] peerIp6, int peerUdp6) {
        static Info read(byte[] p) {
            ByteBuffer b = ByteBuffer.wrap(p).order(ByteOrder.LITTLE_ENDIAN);
            HexFormat hex = HexFormat.of();
            boolean own = p.length >= 36;
            boolean v6 = p.length >= 54;
            return new Info(p.length, hex.formatHex(p, 0, 4), port(b, 4), port(b, 6), Arrays.copyOfRange(p, 8, 24), p[24],
                    Integer.toUnsignedLong(b.getInt(25)), p[29] & 0xFF, own ? hex.formatHex(p, 30, 34) : null,
                    own ? port(b, 34) : -1, v6 ? Arrays.copyOfRange(p, 36, 52) : null, v6 ? port(b, 52) : -1);
        }

        private static int port(ByteBuffer b, int offset) {
            return Short.toUnsignedInt(b.getShort(offset));
        }
    }

    // ---- UDP side of a client ----

    Udp udp6(RunningServer server) throws IOException {
        return open(new Udp(server, ipv6Loopback()));
    }

    Udp udp4(RunningServer server) throws IOException {
        return open(new Udp(server, InetAddress.getByName("127.0.0.1")));
    }

    static final class Udp implements AutoCloseable {
        private final RunningServer server;
        private final InetAddress address;
        private final DatagramSocket socket;

        Udp(RunningServer server, InetAddress address) throws IOException {
            this.server = server;
            this.address = address;
            this.socket = new DatagramSocket(new InetSocketAddress(address, 0));
        }

        int localPort() {
            return socket.getLocalPort();
        }

        void send(int port, byte[] datagram) throws IOException {
            socket.send(new DatagramPacket(datagram, datagram.length, address, port));
        }

        /** The next datagram, which must come from the server's {@code port}. */
        byte[] receive(int port, long timeoutMs) throws IOException {
            byte[] datagram = poll(port, timeoutMs);
            assertNotNull(datagram, "no answer from UDP port " + port);
            return datagram;
        }

        /** {@link #receive}, null when nothing comes. */
        byte[] poll(int port, long timeoutMs) throws IOException {
            DatagramPacket p = new DatagramPacket(new byte[4096], 4096);
            socket.setSoTimeout((int) Math.max(1, timeoutMs));
            try {
                socket.receive(p);
            } catch (SocketTimeoutException e) {
                return null;
            }
            assertEquals(port, p.getPort(), "answered from the port the request came to");
            return Arrays.copyOf(p.getData(), p.getLength());
        }

        /** The UDP key of this address, from a plain status request to TCP + 4. */
        int serverKey() throws IOException {
            int port = server.port + 4;
            send(port, statusRequest(0x55AA1234));
            ByteBuffer b = ByteBuffer.wrap(receive(port, WAIT_MS)).order(ByteOrder.LITTLE_ENDIAN);
            assertEquals((byte) 0x97, b.get(1));
            assertEquals(0x55AA1234, b.getInt(2));
            return b.getInt(2 + 36);
        }

        /** The same from a crypt ping: raw {@code <challenge 4><padding>} to TCP + 12, answered with the challenge as key. */
        int cryptPingKey() throws Exception {
            int port = server.port + 12;
            int challenge = 0x01234567;
            send(port, ByteBuffer.allocate(9).order(ByteOrder.LITTLE_ENDIAN).putInt(challenge)
                    .put(new byte[]{9, 8, 7, 6, 5}).array());
            byte[] answer = UdpObfuscationCompatibilityTest.clientDecrypt(receive(port, WAIT_MS), challenge);
            assertNotNull(answer, "obfuscated with the challenge");
            ByteBuffer b = ByteBuffer.wrap(answer).order(ByteOrder.LITTLE_ENDIAN);
            assertEquals((byte) 0x97, b.get(1));
            assertEquals(challenge, b.getInt(2));
            return b.getInt(2 + 36);
        }

        /** OP_SERVER_DESC_RES (0xA3), headers included, for a request with this challenge, or without one. */
        byte[] description(Integer challenge) throws IOException {
            int port = server.port + 4;
            send(port, datagram(0xA2, challenge == null ? new byte[0]
                    : ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(challenge).array()));
            byte[] answer = receive(port, WAIT_MS);
            assertEquals((byte) 0xE3, answer[0]);
            assertEquals((byte) 0xA3, answer[1]);
            return answer;
        }

        /** 0xA6 {@code <target ID 4><0 4><crypt 1>[<user hash 16>]}, obfuscated when {@code key} is not 0. */
        void requestForeign(int port, long targetId, int crypt, byte[] hash, int key) throws Exception {
            ByteBuffer b = ByteBuffer.allocate(9 + (hash == null ? 0 : hash.length)).order(ByteOrder.LITTLE_ENDIAN)
                    .putInt((int) targetId).putInt(0).put((byte) crypt);
            if (hash != null) b.put(hash);
            byte[] request = datagram(0xA6, b.array());
            send(port, key == 0 ? request : UdpObfuscationCompatibilityTest.clientEncrypt(request, key));
        }

        /**
         * Waits until the server handled what this socket sent to {@code port} before: each port has one thread, which
         * answers a status request after it.
         */
        void barrier(int port) throws IOException {
            int challenge = 0x55AA0000 | ThreadLocalRandom.current().nextInt(0x10000);
            send(port, statusRequest(challenge));
            ByteBuffer b = ByteBuffer.wrap(receive(port, WAIT_MS)).order(ByteOrder.LITTLE_ENDIAN);
            assertEquals((byte) 0xE3, b.get(0));
            assertEquals((byte) 0x97, b.get(1), "nothing but the status reply");
            assertEquals(challenge, b.getInt(2));
        }

        @Override
        public void close() {
            socket.close();
        }
    }

    /** Sends the next proof 0x9F of {@code client} from {@code udp}, obfuscated when {@code key} is not 0, and waits for it. */
    static void prove(Client client, Udp udp, int port, int key) throws Exception {
        byte[] datagram = datagram(0x9F, proof(client.hash, client.token(), ++client.counter));
        udp.send(port, key == 0 ? datagram : UdpObfuscationCompatibilityTest.clientEncrypt(datagram, key));
        udp.barrier(port);
    }

    /** {@code <user hash 16><counter 4 LE><mac 16>}, mac = HMAC-SHA256(token, hash and counter), first 16 bytes. */
    static byte[] proof(byte[] hash, byte[] token, int counter) throws Exception {
        ByteBuffer b = ByteBuffer.allocate(36).order(ByteOrder.LITTLE_ENDIAN).put(hash).putInt(counter);
        Mac hmac = Mac.getInstance("HmacSHA256");
        hmac.init(new SecretKeySpec(token, "HmacSHA256"));
        hmac.update(b.array(), 0, 20);
        return b.put(hmac.doFinal(), 0, 16).array();
    }

    static byte[] datagram(int opcode, byte[] payload) {
        return ByteBuffer.allocate(2 + payload.length).put((byte) 0xE3).put((byte) opcode).put(payload).array();
    }

    /** OP_GLOBSERVSTATREQ. */
    static byte[] statusRequest(int challenge) {
        return datagram(0x96, ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(challenge).array());
    }
}
