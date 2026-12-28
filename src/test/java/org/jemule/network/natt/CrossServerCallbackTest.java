package org.jemule.network.natt;

import org.jemule.config.NatTraversalConfig;
import org.jemule.core.ClientState;
import org.jemule.network.Packet;
import org.jemule.network.natt.CrossServerCallback.Outcome;
import org.jemule.protocol.Tag;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Cross-server NAT callback as agreed in andrey23127/ed2k-server#40 (ed2k-server 0.9.86) and read by aMule master
 * a6d6290be0 (NatServerHolePunch::ParseForeignCallbackAnswer, LugdunumNatTraversal::ParseForwardedCallback).
 */
class CrossServerCallbackTest {

    static final long TARGET_ID = 7;
    static final byte[] TARGET_HASH = hash(0x11);
    static final int EXTENSION = ClientState.SRVCAP_NATTRAVERSAL | ClientState.SRVCAP_HOLEPUNCH_EXTENSION;

    record Tcp(long clientId, Packet packet) {
    }

    record Udp(DatagramSocket socket, UdpEndpoint to, byte[] datagram) {
    }

    final AtomicLong now = new AtomicLong(1_000_000);
    final AtomicBoolean enabled = new AtomicBoolean(true);
    final AtomicBoolean crossServer = new AtomicBoolean(true);
    final Set<InetAddress> blocked = new HashSet<>();
    final List<Tcp> tcp = new CopyOnWriteArrayList<>();
    final List<Udp> udp = new CopyOnWriteArrayList<>();
    NatCallbackService service;
    ClientState target;
    InetAddress requesterIp;
    InetAddress targetIp;
    DatagramSocket obfuscationPort;

    @BeforeEach
    void setup() throws Exception {
        service = new NatCallbackService(enabled::get, crossServer::get, blocked::contains, now::get,
                new NatCallbackService.Transport() {
                    @Override public void sendTcp(long clientId, Packet packet) { tcp.add(new Tcp(clientId, packet)); }
                    @Override public void sendUdp(DatagramSocket socket, UdpEndpoint to, byte[] datagram) {
                        udp.add(new Udp(socket, to, datagram));
                    }
                });
        requesterIp = InetAddress.getByName("192.0.2.10");
        targetIp = InetAddress.getByName("198.51.100.20");
        obfuscationPort = new DatagramSocket(null); // an identity only: nothing is sent through it
        target = login(targetIp, TARGET_ID, TARGET_HASH, EXTENSION | ClientState.SRVCAP_SUPPORTCRYPT);
    }

    @AfterEach
    void tearDown() {
        obfuscationPort.close();
    }

    /** A client that opted in at login (LoginHandler registers only those). */
    ClientState login(InetAddress ip, long id, byte[] userHash, int caps) {
        ClientState client = new ClientState(ip, 4662, id, now.get(), new AtomicLong(now.get()));
        client.setUserHash(userHash);
        client.setServerCaps(caps);
        service.register(client);
        return client;
    }

    static byte[] hash(int b) {
        byte[] h = new byte[16];
        Arrays.fill(h, (byte) b);
        return h;
    }

    /** OP_NAT_CALLBACKREQUEST payload as NatServerHolePunch::BuildForeignCallbackRequest builds it (crypt -1: none). */
    static byte[] request(long targetId, int crypt) {
        ByteBuffer b = ByteBuffer.allocate(crypt < 0 ? 8 : 9).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt((int) targetId).putInt(0);
        if (crypt >= 0) b.put((byte) crypt);
        return b.array();
    }

    NatCallbackService.Outcome ask(InetAddress from, int port, long targetId, int crypt) {
        return service.handleCallbackRequest(request(targetId, crypt), from, port, true, obfuscationPort);
    }

    Outcome askOutcome(InetAddress from, int port, long targetId, int crypt) {
        return service.crossServer().onRequest(targetId, crypt, from, port, obfuscationPort);
    }

    void sendKeepalive(InetAddress from, int port) {
        service.handleKeepalive(TARGET_HASH.clone(), from, port, false);
    }

    void advance(long ms) {
        now.addAndGet(ms);
        service.tick();
    }

    List<Packet> wakes(long id) {
        return tcp.stream().filter(t -> t.clientId() == id).map(Tcp::packet).toList();
    }

    @Test
    void theTargetIsWokenAndItsNextKeepaliveGoesToTheRequester() {
        assertEquals(NatCallbackService.Outcome.FOREIGN_WOKEN, ask(requesterIp, 4672, TARGET_ID, 0x01));

        // 0x37 <requester IP 4><requester UDP port 2><0 4><crypt 1>: ParseForwardedCallback, no hash
        List<Packet> wakes = wakes(TARGET_ID);
        assertEquals(1, wakes.size());
        Packet wake = wakes.getFirst();
        assertEquals(Packet.PROTOCOL_ED2K, wake.protocol());
        assertEquals(NatOpcodes.OP_NAT_CALLBACKREQUESTED, wake.opcode());
        assertEquals(11, wake.data().length);
        ByteBuffer w = ByteBuffer.wrap(wake.data()).order(ByteOrder.LITTLE_ENDIAN);
        assertEquals((int) ClientState.ipToLong(requesterIp), w.getInt());
        assertEquals(4672, Short.toUnsignedInt(w.getShort()));
        assertEquals(0, w.getInt(), "requester ID 0: a cross-server wake");
        assertEquals(0x01, w.get(), "the requester's crypt byte as it sent it");
        assertTrue(udp.isEmpty(), "the answer waits for the target's 0x9F");

        // The target's 0x9F burst: its source is the endpoint the requester punches and dials
        advance(300);
        sendKeepalive(targetIp, 51234);
        assertEquals(1, udp.size());
        Udp sent = udp.getFirst();
        assertSame(obfuscationPort, sent.socket(), "from the port the request came to");
        assertEquals(new UdpEndpoint(requesterIp, 4672), sent.to(), "to the requester's endpoint");
        byte[] answer = sent.datagram();
        assertEquals(2 + 27, answer.length, "always 27 bytes (ParseForeignCallbackAnswer)");
        assertEquals(Packet.PROTOCOL_ED2K, answer[0]);
        assertEquals(NatOpcodes.OP_NAT_CALLBACKREQUESTED_UDP, answer[1]);
        ByteBuffer a = ByteBuffer.wrap(answer, 2, 27).order(ByteOrder.LITTLE_ENDIAN);
        assertEquals((int) ClientState.ipToLong(targetIp), a.getInt());
        assertEquals(51234, Short.toUnsignedInt(a.getShort()));
        assertEquals(TARGET_ID, a.getInt());
        assertEquals(0x01, a.get(), "target supports the crypt layer, nobody asks for it: no 0x80");
        byte[] h = new byte[16];
        a.get(h);
        assertArrayEquals(TARGET_HASH, h);
        assertEquals(1, service.crossServer().count(Outcome.WOKEN));

        // A second 0x9F of the burst does not answer again; the copies follow at +1.2 s and +3 s
        sendKeepalive(targetIp, 51234);
        assertEquals(1, udp.size());
        advance(1_199);
        assertEquals(1, udp.size());
        advance(1);
        assertEquals(2, udp.size());
        assertArrayEquals(answer, udp.get(1).datagram());
        advance(1_800);
        assertEquals(3, udp.size());
        advance(10_000);
        assertEquals(3, udp.size(), "two copies only");
        assertEquals(0, service.crossServer().inFlight());
        assertEquals(1, service.crossServer().answers());
    }

    @Test
    void withoutAKeepaliveWithinThreeSecondsTheLastKnownEndpointIsSent() {
        sendKeepalive(targetIp, 40000); // the periodic 0x9F, before the request
        assertEquals(Optional.of(new UdpEndpoint(targetIp, 40000)), service.endpointOf(TARGET_ID));

        assertEquals(Outcome.WOKEN, askOutcome(requesterIp, 4672, TARGET_ID, 0));
        advance(2_999);
        assertTrue(udp.isEmpty());
        advance(1);
        assertEquals(1, udp.size());
        ByteBuffer a = ByteBuffer.wrap(udp.getFirst().datagram(), 2, 27).order(ByteOrder.LITTLE_ENDIAN);
        assertEquals((int) ClientState.ipToLong(targetIp), a.getInt());
        assertEquals(40000, Short.toUnsignedInt(a.getShort()));
    }

    @Test
    void noEndpointKnownMeansNoAnswer() {
        assertEquals(Outcome.WOKEN, askOutcome(requesterIp, 4672, TARGET_ID, 0));
        advance(10_000);
        assertTrue(udp.isEmpty());
        assertEquals(0, service.crossServer().inFlight());
    }

    @Test
    void aLugdunumOnlyTargetIsWokenButItsRequesterGetsNothing() throws Exception {
        ClientState lugdunum = login(InetAddress.getByName("198.51.100.30"), 9, hash(0x22),
                ClientState.SRVCAP_NATTRAVERSAL);
        assertEquals(Outcome.WOKEN_WITHOUT_ANSWER, askOutcome(requesterIp, 4672, 9, 0));
        List<Packet> wakes = wakes(9);
        assertEquals(1, wakes.size());
        assertArrayEquals(NatCallbackService.notice(ClientState.ipToLong(requesterIp), 4672, 0, 0, null, 0),
                wakes.getFirst().data(), "Lugdunum's notice, requester ID 0, no hash");
        service.onKeepalive(9, lugdunum.address(), 41000);
        advance(10_000);
        assertTrue(udp.isEmpty(), "Lugdunum-only: the target dials the requester itself");
    }

    @Test
    void unknownHighIdOrStockTargetsGetNothingAndTheRequesterNoAnswer() throws Exception {
        // A stock client is never registered (no 0x1000); a HighID is not registered either
        login(InetAddress.getByName("198.51.100.41"), 0x29643326L, hash(0x44), EXTENSION);
        assertEquals(Outcome.UNKNOWN_TARGET, askOutcome(requesterIp, 4672, 12345, 0));
        assertEquals(Outcome.UNKNOWN_TARGET, askOutcome(requesterIp, 4672, 0x29643326L, 0));
        assertEquals(Outcome.UNKNOWN_TARGET, askOutcome(requesterIp, 4672, 0, 0));
        advance(10_000);
        assertTrue(tcp.isEmpty());
        assertTrue(udp.isEmpty());
    }

    @Test
    void aPlainOrFilteredRequestIsDropped() {
        assertEquals(NatCallbackService.Outcome.NOT_OBFUSCATED,
                service.handleCallbackRequest(request(TARGET_ID, 0), requesterIp, 4672, false, obfuscationPort));
        blocked.add(requesterIp);
        assertEquals(Outcome.BLOCKED, askOutcome(requesterIp, 4672, TARGET_ID, 0));
        assertEquals(NatCallbackService.Outcome.FOREIGN_REFUSED, ask(requesterIp, 4672, TARGET_ID, 0));
        assertTrue(tcp.isEmpty());
    }

    @Test
    void aRepeatedRequestWakesOnce() {
        assertEquals(Outcome.WOKEN, askOutcome(requesterIp, 4672, TARGET_ID, 0));
        assertEquals(Outcome.IN_FLIGHT, askOutcome(requesterIp, 4672, TARGET_ID, 0));
        assertEquals(1, tcp.size());
        // Another requester endpoint is another request
        assertEquals(Outcome.WOKEN, askOutcome(requesterIp, 4673, TARGET_ID, 0));
        assertEquals(2, tcp.size());
    }

    @Test
    void aSourceIpGetsABurstOfTenThenOneASecond() throws Exception {
        for (int i = 0; i < 10; i++) {
            assertNotEquals(Outcome.RATE_LIMITED, askOutcome(requesterIp, 4672, 1000 + i, 0));
        }
        assertEquals(Outcome.RATE_LIMITED, askOutcome(requesterIp, 4672, 2000, 0));
        assertNotEquals(Outcome.RATE_LIMITED, askOutcome(InetAddress.getByName("192.0.2.11"), 4672, 2000, 0),
                "per source IP");
        now.addAndGet(1_000);
        assertNotEquals(Outcome.RATE_LIMITED, askOutcome(requesterIp, 4672, 2001, 0));
        assertEquals(Outcome.RATE_LIMITED, askOutcome(requesterIp, 4672, 2002, 0));
    }

    @Test
    void aSourceIpNamesAtMostSixtyTargetsInTenMinutes() {
        for (int i = 0; i < 60; i++) {
            now.addAndGet(1_000);
            assertEquals(Outcome.UNKNOWN_TARGET, askOutcome(requesterIp, 4672, 5000 + i, 0), "counted, known or not");
        }
        now.addAndGet(1_000);
        assertEquals(Outcome.TOO_MANY_TARGETS, askOutcome(requesterIp, 4672, TARGET_ID, 0));
        now.addAndGet(1_000);
        assertEquals(Outcome.UNKNOWN_TARGET, askOutcome(requesterIp, 4672, 5000, 0), "a target already named");
        assertTrue(tcp.isEmpty(), "a sweep over LowIDs stops before it reaches the real one");
        now.addAndGet(CrossServerCallback.TARGET_WINDOW_MS);
        assertEquals(Outcome.WOKEN, askOutcome(requesterIp, 4672, TARGET_ID, 0));
    }

    @Test
    void aTargetIsWokenAtMostSixTimesAMinute() throws Exception {
        for (int i = 0; i < 6; i++) {
            assertEquals(Outcome.WOKEN, askOutcome(InetAddress.getByName("192.0.2." + (20 + i)), 4672, TARGET_ID, 0));
        }
        assertEquals(Outcome.TARGET_RATE_LIMITED, askOutcome(InetAddress.getByName("192.0.2.30"), 4672, TARGET_ID, 0));
        assertEquals(6, tcp.size());
        advance(CrossServerCallback.WAKE_WINDOW_MS);
        assertEquals(Outcome.WOKEN, askOutcome(InetAddress.getByName("192.0.2.31"), 4672, TARGET_ID, 0));
    }

    @Test
    void atMostFourRequestersWaitForOneTarget() throws Exception {
        for (int i = 0; i < 5; i++) {
            assertEquals(Outcome.WOKEN, askOutcome(InetAddress.getByName("192.0.2." + (40 + i)), 4672, TARGET_ID, 0));
        }
        assertEquals(4, service.crossServer().inFlight(), "the oldest was dropped");
        sendKeepalive(targetIp, 51234);
        assertEquals(4, udp.size());
    }

    @Test
    void cryptRules() {
        int support = CrossServerCallback.CRYPT_SUPPORT;
        int request = CrossServerCallback.CRYPT_REQUEST;
        int require = CrossServerCallback.CRYPT_REQUIRE;
        int all = support | request | require;
        // With an answer the requester dials with the target's hash: "require" needs the other side's support only
        assertTrue(CrossServerCallback.cryptCompatible(true, all, support));
        assertTrue(CrossServerCallback.cryptCompatible(true, support, all));
        assertFalse(CrossServerCallback.cryptCompatible(true, all, 0));
        assertFalse(CrossServerCallback.cryptCompatible(true, 0, all));
        assertTrue(CrossServerCallback.cryptCompatible(true, 0, 0));
        // A Lugdunum-only target dials without the requester's hash: nobody may require the layer
        assertFalse(CrossServerCallback.cryptCompatible(false, all, all));
        assertTrue(CrossServerCallback.cryptCompatible(false, support | request, support));

        assertEquals(0x01 | 0x80, CrossServerCallback.answerCrypt(support, support | request));
        assertEquals(0x03 | 0x80, CrossServerCallback.answerCrypt(support | request, support));
        assertEquals(0x01, CrossServerCallback.answerCrypt(support, support));
        assertEquals(0x03, CrossServerCallback.answerCrypt(support | request, 0));
    }

    @Test
    void cryptMismatchesAreRefused() throws Exception {
        login(InetAddress.getByName("198.51.100.50"), 13, hash(0x55), EXTENSION); // no crypt layer
        assertEquals(Outcome.CRYPT_MISMATCH, askOutcome(requesterIp, 4672, 13, 0x07));
        assertEquals(Outcome.WOKEN, askOutcome(requesterIp, 4672, 13, 0x01));
        // A Lugdunum-only target: a required layer on either side stops it
        login(InetAddress.getByName("198.51.100.51"), 15, hash(0x56),
                ClientState.SRVCAP_NATTRAVERSAL | ClientState.SRVCAP_SUPPORTCRYPT | ClientState.SRVCAP_REQUESTCRYPT
                        | ClientState.SRVCAP_REQUIRECRYPT);
        assertEquals(Outcome.CRYPT_MISMATCH, askOutcome(requesterIp, 4672, 15, 0x07));
        assertEquals(1, tcp.size());
    }

    @Test
    void aKeepaliveFromAnotherAddressAnswersNobody() throws Exception {
        assertEquals(Outcome.WOKEN, askOutcome(requesterIp, 4672, TARGET_ID, 0));
        // A user hash is public: from another address it moves nothing
        sendKeepalive(InetAddress.getByName("203.0.113.66"), 50000);
        assertTrue(service.endpointOf(TARGET_ID).isEmpty());
        assertTrue(udp.isEmpty());

        sendKeepalive(targetIp, 50000);
        assertEquals(1, udp.size());
    }

    @Test
    void aTargetWithTheHolePunchAloneIsNotWoken() throws Exception {
        // It announced a UDP port but not 0x1000: a session for the hole punch, no opt-in to the callback (#162)
        ClientState client = new ClientState(InetAddress.getByName("198.51.100.42"), 4662, 13, now.get(),
                new AtomicLong(now.get()));
        client.setUserHash(hash(0x55));
        service.register(client, false);
        assertEquals(Outcome.UNKNOWN_TARGET, askOutcome(requesterIp, 4672, 13, 0));
        assertEquals(NatCallbackService.Outcome.FOREIGN_REFUSED, ask(requesterIp, 4673, 13, 0));
        advance(10_000);
        assertTrue(tcp.isEmpty());
        assertTrue(udp.isEmpty());
        assertEquals(0, service.crossServer().inFlight());
    }

    @Test
    void aTargetThatLeftWhileWaitedForIsNotAnswered() throws Exception {
        sendKeepalive(targetIp, 40000);
        assertEquals(Outcome.WOKEN, askOutcome(requesterIp, 4672, TARGET_ID, 0));
        service.unregister(target);
        assertEquals(Outcome.UNKNOWN_TARGET, askOutcome(requesterIp, 4673, TARGET_ID, 0));
        // Another client takes the LowID: the old request does not answer with its endpoint
        ClientState next = login(targetIp, TARGET_ID, hash(0x66), EXTENSION);
        service.onKeepalive(TARGET_ID, next.address(), 40001);
        advance(5_000);
        assertTrue(udp.isEmpty());
    }

    @Test
    void offByDefaultAndAnnouncedOnlyWhenTaken() {
        assertEquals(NatTraversalConfig.DEFAULT, NatTraversalConfig.fromProperties(new java.util.Properties()));
        assertFalse(NatTraversalConfig.DEFAULT.natCallbackCrossServer());
        assertFalse(new NatTraversalConfig(false, false, false, true).crossServerEnabled(), "needs natCallback");
        assertTrue(new NatTraversalConfig(true, false, false, true).crossServerEnabled());

        assertEquals(Tag.SERVER_UDP_FLAGS | Tag.UDPFLG_FOREIGN_CALLBACK, service.udpFlags());
        assertEquals(0x100000, Tag.UDPFLG_FOREIGN_CALLBACK);

        // natCallbackCrossServer alone does nothing
        enabled.set(false);
        assertEquals(Tag.SERVER_UDP_FLAGS, service.udpFlags());
        assertEquals(NatCallbackService.Outcome.DISABLED, ask(requesterIp, 4672, TARGET_ID, 0));

        enabled.set(true);
        crossServer.set(false);
        assertEquals(Tag.SERVER_UDP_FLAGS, service.udpFlags());
        assertEquals(NatCallbackService.Outcome.FOREIGN_UNSUPPORTED, ask(requesterIp, 4672, TARGET_ID, 0));
        assertTrue(tcp.isEmpty(), "a foreign request is dropped while the cross-server callback is off");
    }

    @Test
    void aTargetThatAskedItselfWithinTwentySecondsIsWokenByUdp() throws Exception {
        login(InetAddress.getByName("198.51.100.60"), 21, hash(0x77), ClientState.SRVCAP_NATTRAVERSAL);
        // The target's own same-server 0xA6, from its login IP: its NAT mapping towards the server is open
        byte[] own = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putInt(21).putInt((int) TARGET_ID).array();
        service.handleCallbackRequest(own, targetIp, 52000, true, obfuscationPort);
        udp.clear();
        tcp.clear();

        now.addAndGet(5_000);
        assertEquals(Outcome.WOKEN, askOutcome(requesterIp, 4672, TARGET_ID, 0x01));
        assertTrue(tcp.isEmpty());
        assertEquals(1, udp.size());
        Udp wake = udp.getFirst();
        assertEquals(new UdpEndpoint(targetIp, 52000), wake.to());
        assertEquals(NatOpcodes.OP_NAT_CALLBACKREQUESTED_UDP, wake.datagram()[1]);
        assertEquals(2 + 11, wake.datagram().length, "requester ID 0, no hash");
        assertEquals(0, ByteBuffer.wrap(wake.datagram(), 2 + 6, 4).order(ByteOrder.LITTLE_ENDIAN).getInt());

        now.addAndGet(NatCallbackService.UDP_FRESH_MS);
        assertEquals(Outcome.WOKEN, askOutcome(requesterIp, 4673, TARGET_ID, 0x01));
        assertEquals(1, tcp.size(), "by TCP once its own request is older");
    }

    @Test
    void theCryptByteIsOptional() {
        assertEquals(NatCallbackService.Outcome.FOREIGN_WOKEN, ask(requesterIp, 4672, TARGET_ID, -1));
        assertEquals(1, tcp.size());
        assertEquals(0, tcp.getFirst().packet().data()[10], "absent crypt byte: none");
    }

    // ---- the requester's user hash (#154)

    static final byte[] REQUESTER_HASH = hash(0x5A);
    static final int REQUIRE = ClientState.SRVCAP_SUPPORTCRYPT | ClientState.SRVCAP_REQUESTCRYPT
            | ClientState.SRVCAP_REQUIRECRYPT;

    /** The request with the requester's hash after the crypt byte, as aMule and eMuleQt would send it. */
    static byte[] requestWithHash(long targetId, int crypt, byte[] userHash) {
        return ByteBuffer.allocate(25).order(ByteOrder.LITTLE_ENDIAN).putInt((int) targetId).putInt(0)
                .put((byte) crypt).put(userHash).array();
    }

    NatCallbackService.Outcome askWithHash(long targetId, int crypt, byte[] userHash) {
        return service.handleCallbackRequest(requestWithHash(targetId, crypt, userHash), requesterIp, 4672, true,
                obfuscationPort);
    }

    @Test
    void theRequestersHashGoesToAnExtensionTargetThatRequiresObfuscation() throws Exception {
        login(InetAddress.getByName("198.51.100.70"), 30, hash(0x33), EXTENSION | REQUIRE);
        assertEquals(NatCallbackService.Outcome.FOREIGN_WOKEN, askWithHash(30, 0x07, REQUESTER_HASH));

        // The layout and the rule of the same-server notice: 27 bytes, 0x80 in the crypt byte, the requester's hash
        List<Packet> wakes = wakes(30);
        assertEquals(1, wakes.size());
        byte[] body = wakes.getFirst().data();
        assertEquals(27, body.length);
        ByteBuffer w = ByteBuffer.wrap(body).order(ByteOrder.LITTLE_ENDIAN);
        assertEquals((int) ClientState.ipToLong(requesterIp), w.getInt());
        assertEquals(4672, Short.toUnsignedInt(w.getShort()));
        assertEquals(0, w.getInt(), "requester ID 0: still a cross-server wake");
        assertEquals(0x87, w.get() & 0xFF, "the requester's options, with 0x80: the hash follows");
        assertArrayEquals(REQUESTER_HASH, Arrays.copyOfRange(body, 11, 27));
        assertArrayEquals(NatCallbackService.notice(ClientState.ipToLong(requesterIp), 4672, 0, 0x07, REQUESTER_HASH,
                REQUIRE >> 9), body, "built as the same-server notice");
        assertEquals(1L, crossServerStats().get("wakes_with_hash"));
    }

    @Test
    void theHashAlsoGoesInAUdpWake() throws Exception {
        byte[] own = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putInt(99).putInt((int) TARGET_ID).array();
        service.handleCallbackRequest(own, targetIp, 52000, true, obfuscationPort);
        udp.clear();
        tcp.clear();
        assertEquals(NatCallbackService.Outcome.FOREIGN_WOKEN, askWithHash(TARGET_ID, 0x03, REQUESTER_HASH));
        assertTrue(tcp.isEmpty());
        byte[] datagram = udp.getFirst().datagram();
        assertEquals(2 + 27, datagram.length);
        assertEquals(0x83, datagram[2 + 10] & 0xFF);
        assertArrayEquals(REQUESTER_HASH, Arrays.copyOfRange(datagram, 2 + 11, 2 + 27));
    }

    @Test
    void withoutTheLayerToUseTheWakeStaysAsBefore() throws Exception {
        // Both only support the crypt layer, nobody asks for it: no hash, as the same-server notice
        assertEquals(NatCallbackService.Outcome.FOREIGN_WOKEN, askWithHash(TARGET_ID, 0x01, REQUESTER_HASH));
        assertArrayEquals(CrossServerCallback.wake(ClientState.ipToLong(requesterIp), 4672, 0x01),
                wakes(TARGET_ID).getFirst().data());

        // The requester requires the layer without asking for it, the target only supports it: accepted today
        // without the hash, so it is not refused now
        login(InetAddress.getByName("198.51.100.71"), 31, hash(0x34), EXTENSION | ClientState.SRVCAP_SUPPORTCRYPT);
        assertEquals(NatCallbackService.Outcome.FOREIGN_WOKEN, askWithHash(31, 0x05, REQUESTER_HASH));
        assertArrayEquals(CrossServerCallback.wake(ClientState.ipToLong(requesterIp), 4672, 0x05),
                wakes(31).getFirst().data());

        // A hash of zeros is no hash
        login(InetAddress.getByName("198.51.100.72"), 32, hash(0x35), EXTENSION | REQUIRE);
        assertEquals(NatCallbackService.Outcome.FOREIGN_WOKEN, askWithHash(32, 0x07, new byte[16]));
        assertEquals(11, wakes(32).getFirst().data().length);
        assertEquals(0L, crossServerStats().get("wakes_with_hash"));
    }

    @Test
    void aLugdunumOnlyTargetNeverGetsTheHash() throws Exception {
        login(InetAddress.getByName("198.51.100.73"), 33, hash(0x36),
                ClientState.SRVCAP_NATTRAVERSAL | ClientState.SRVCAP_SUPPORTCRYPT | ClientState.SRVCAP_REQUESTCRYPT);
        assertEquals(NatCallbackService.Outcome.FOREIGN_WOKEN, askWithHash(33, 0x03, REQUESTER_HASH));
        assertEquals(11, wakes(33).getFirst().data().length, "its bytes stay as now");
    }

    @Test
    void theHashIsReadOnlyFromTwentyFiveBytesAndBytesBeyondAreIgnored() {
        byte[] shortRequest = Arrays.copyOf(requestWithHash(TARGET_ID, 0x03, REQUESTER_HASH), 24);
        assertEquals(NatCallbackService.Outcome.FOREIGN_WOKEN,
                service.handleCallbackRequest(shortRequest, requesterIp, 4672, true, obfuscationPort));
        assertEquals(11, tcp.getLast().packet().data().length, "24 bytes: no hash");

        byte[] longer = Arrays.copyOf(requestWithHash(TARGET_ID, 0x03, REQUESTER_HASH), 40);
        assertEquals(NatCallbackService.Outcome.FOREIGN_WOKEN,
                service.handleCallbackRequest(longer, requesterIp, 4673, true, obfuscationPort));
        assertArrayEquals(REQUESTER_HASH, Arrays.copyOfRange(tcp.getLast().packet().data(), 11, 27));
    }

    // ---- over IPv6 (#158)

    static final String REQUESTER6 = "2001:db8:beef::99";
    static final String TARGET6 = "2001:db8:cafe::42";

    static InetAddress ip(String address) {
        try {
            return InetAddress.getByName(address);
        } catch (java.net.UnknownHostException e) {
            throw new IllegalArgumentException(e);
        }
    }

    /** The whole path from the datagram's payload, then what CrossServerCallback made of it. */
    NatCallbackService.Outcome ask6(String from, int port, long targetId, int crypt) {
        return service.handleCallbackRequest(requestWithHash(targetId, crypt, REQUESTER_HASH), ip(from), port, true,
                obfuscationPort);
    }

    Outcome outcome6(String from, int port, long targetId, int crypt) {
        return service.crossServer().onRequest(targetId, crypt, REQUESTER_HASH, ip(from), port, obfuscationPort);
    }

    void assertNothingSent() {
        advance(10_000);
        assertTrue(tcp.isEmpty());
        assertTrue(udp.isEmpty());
        assertEquals(0, service.crossServer().inFlight());
    }

    /** The 54-byte 0x61, field by field as ed2k-server's handle_foreign_v6 builds it. */
    static byte[] wake6(int crypt, String own, int ownPort, String requester, int port) {
        ByteBuffer b = ByteBuffer.allocate(54).order(ByteOrder.LITTLE_ENDIAN);
        b.put(new byte[8]).put(REQUESTER_HASH).put((byte) 1).putInt(0xFFFFFFFF).put((byte) crypt);
        b.put(own == null ? new byte[4] : ip(own).getAddress()).putShort((short) ownPort);
        return b.put(ip(requester).getAddress()).putShort((short) port).array();
    }

    static byte[] answer6(long targetId, int crypt, byte[] hash, String target, int port) {
        ByteBuffer b = ByteBuffer.allocate(2 + 45).order(ByteOrder.LITTLE_ENDIAN);
        b.put((byte) 0xE3).put((byte) 0xA7).put(new byte[6]).putInt((int) targetId).put((byte) crypt).put(hash);
        return b.put(ip(target).getAddress()).putShort((short) port).array();
    }

    @Test
    void overIpv6TheTargetGetsA54ByteInfoAndTheRequesterItsEndpointAtOnce() {
        service.onKeepalive6(TARGET_ID, ip(TARGET6), 51234);
        assertEquals(NatCallbackService.Outcome.FOREIGN_WOKEN, ask6(REQUESTER6, 41234, TARGET_ID, 0x03));

        assertEquals(1, tcp.size());
        assertEquals(TARGET_ID, tcp.getFirst().clientId());
        Packet wake = tcp.getFirst().packet();
        assertEquals(Packet.PROTOCOL_ED2K, wake.protocol());
        assertEquals(NatOpcodes.OP_LOWID_HOLEPUNCH_INFO, wake.opcode());
        assertArrayEquals(wake6(0x03, null, 0, REQUESTER6, 41234), wake.data(),
                "without a fresh IPv4 0x9F, bytes 30 to 35 are zeros");

        assertEquals(1, udp.size(), "the endpoint is known: no wait");
        Udp sent = udp.getFirst();
        assertSame(obfuscationPort, sent.socket(), "from the port the request came to");
        assertEquals(new UdpEndpoint(ip(REQUESTER6), 41234), sent.to());
        byte[] answer = answer6(TARGET_ID, 0x81, TARGET_HASH, TARGET6, 51234);
        assertArrayEquals(answer, sent.datagram(), "both support the crypt layer, the requester asks for it: 0x80");

        // The copies at +1.2 s and +3 s, and nothing more; the wake is not repeated
        advance(1_199);
        assertEquals(1, udp.size());
        advance(1);
        assertEquals(2, udp.size());
        advance(1_799);
        assertEquals(2, udp.size());
        advance(1);
        assertEquals(3, udp.size());
        advance(10_000);
        assertEquals(3, udp.size());
        for (Udp copy : udp) {
            assertArrayEquals(answer, copy.datagram());
            assertEquals(sent.to(), copy.to());
            assertSame(obfuscationPort, copy.socket());
        }
        assertEquals(1, tcp.size());
        assertEquals(0, service.crossServer().inFlight());
        assertEquals(1L, crossServerStats().get("woken"));
        assertEquals(1L, crossServerStats().get("answers"));
        assertEquals(1L, crossServerStats().get("wakes_ipv6"));
        assertEquals(1L, crossServerStats().get("answers_ipv6"));
    }

    @Test
    void overIpv6TheWakeTellsTheTargetItsFreshIpv4Endpoint() {
        service.onKeepalive(TARGET_ID, ip("203.0.113.7"), 45678);
        service.onKeepalive6(TARGET_ID, ip(TARGET6), 51234);
        assertEquals(Outcome.WOKEN, outcome6(REQUESTER6, 41234, TARGET_ID, 0x01));
        assertArrayEquals(wake6(0x01, "203.0.113.7", 45678, REQUESTER6, 41234), tcp.getFirst().packet().data());

        // Its IPv4 0x9F has expired, its IPv6 one is newer
        now.addAndGet(NatCallbackService.KEEPALIVE_TTL_MS + 1);
        service.onKeepalive6(TARGET_ID, ip(TARGET6), 51234);
        assertEquals(Outcome.WOKEN, outcome6(REQUESTER6, 41235, TARGET_ID, 0x01));
        assertArrayEquals(wake6(0x01, null, 0, REQUESTER6, 41235), tcp.getLast().packet().data());
    }

    @Test
    void overIpv6TheTargetNeedsNoLoginBitAndIsAlwaysWokenByTcp() throws Exception {
        // Registered for the hole punch only, by its CT_EMULE_UDPPORTS
        ClientState plain = new ClientState(ip("198.51.100.80"), 4662, 40, now.get(), new AtomicLong(now.get()));
        plain.setUserHash(hash(0x40));
        service.register(plain, false);
        service.onKeepalive6(40, ip("2001:db8:cafe::40"), 50040);
        assertEquals(Outcome.WOKEN, outcome6(REQUESTER6, 41234, 40, 0));
        assertEquals(NatOpcodes.OP_LOWID_HOLEPUNCH_INFO, wakes(40).getFirst().opcode());
        assertArrayEquals(answer6(40, 0, hash(0x40), "2001:db8:cafe::40", 50040), udp.getFirst().datagram());

        // A target that sent its own 0xA6 a moment ago would be woken by UDP over IPv4
        login(ip("198.51.100.81"), 41, hash(0x41), EXTENSION);
        service.onKeepalive6(41, ip("2001:db8:cafe::41"), 50041);
        byte[] own = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putInt(99).putInt(41).array();
        service.handleCallbackRequest(own, ip("198.51.100.81"), 52000, true, obfuscationPort);
        udp.clear();
        assertEquals(Outcome.WOKEN, outcome6(REQUESTER6, 41234, 41, 0));
        assertEquals(1, wakes(41).size());
        assertEquals(1, udp.size(), "the answer only");
        assertEquals(new UdpEndpoint(ip(REQUESTER6), 41234), udp.getFirst().to());
    }

    @Test
    void overIpv6TheHashIsRequired() {
        service.onKeepalive6(TARGET_ID, ip(TARGET6), 51234);
        byte[] full = requestWithHash(TARGET_ID, 0x01, REQUESTER_HASH);
        for (byte[] request : List.of(request(TARGET_ID, -1), request(TARGET_ID, 0x01), Arrays.copyOf(full, 24),
                requestWithHash(TARGET_ID, 0x01, new byte[16]))) {
            assertEquals(NatCallbackService.Outcome.FOREIGN_REFUSED,
                    service.handleCallbackRequest(request, ip(REQUESTER6), 41234, true, obfuscationPort));
        }
        assertEquals(4, service.crossServer().count(Outcome.NO_HASH));
        assertEquals(0, service.crossServer().trackedSources(), "refused before any limit");
        assertNothingSent();
    }

    @Test
    void overIpv6APlainOrFilteredRequestIsDropped() {
        service.onKeepalive6(TARGET_ID, ip(TARGET6), 51234);
        assertEquals(NatCallbackService.Outcome.NOT_OBFUSCATED, service.handleCallbackRequest(
                requestWithHash(TARGET_ID, 0x01, REQUESTER_HASH), ip(REQUESTER6), 41234, false, obfuscationPort));
        assertEquals(NatCallbackService.Outcome.SHORT, ask6(REQUESTER6, 0, TARGET_ID, 0x01));
        crossServer.set(false);
        assertEquals(NatCallbackService.Outcome.FOREIGN_UNSUPPORTED, ask6(REQUESTER6, 41234, TARGET_ID, 0x01));
        crossServer.set(true);
        blocked.add(ip(REQUESTER6));
        assertEquals(Outcome.BLOCKED, outcome6(REQUESTER6, 41234, TARGET_ID, 0x01));
        assertEquals(0, service.crossServer().trackedSources());
        assertNothingSent();
    }

    @Test
    void overIpv6AnUnknownTargetOrOneWithoutAFreshIpv6KeepaliveIsRefused() {
        assertEquals(Outcome.UNKNOWN_TARGET, outcome6(REQUESTER6, 41234, 12345, 0x01));
        assertEquals(Outcome.UNKNOWN_TARGET, outcome6(REQUESTER6, 41234, 0, 0x01));
        assertEquals(Outcome.UNKNOWN_TARGET, outcome6(REQUESTER6, 41234, 0x29643326L, 0x01));

        service.onKeepalive(TARGET_ID, targetIp, 40000); // over IPv4 only
        assertEquals(Outcome.NO_IPV6_ENDPOINT, outcome6(REQUESTER6, 41234, TARGET_ID, 0x01));
        service.onKeepalive6(TARGET_ID, ip(TARGET6), 51234);
        now.addAndGet(NatCallbackService.KEEPALIVE_TTL_MS + 1);
        assertEquals(Outcome.NO_IPV6_ENDPOINT, outcome6(REQUESTER6, 41234, TARGET_ID, 0x01));
        assertNothingSent();
    }

    @Test
    void overIpv6TheCryptRulesAreThoseOfAnAnsweredRequest() {
        int all = 0x07;
        login(ip("198.51.100.82"), 42, hash(0x42), EXTENSION); // no crypt layer
        login(ip("198.51.100.83"), 43, hash(0x43), EXTENSION | REQUIRE);
        service.onKeepalive6(42, ip("2001:db8:cafe::42"), 50042);
        service.onKeepalive6(43, ip("2001:db8:cafe::43"), 50043);
        assertEquals(Outcome.CRYPT_MISMATCH, outcome6(REQUESTER6, 41234, 42, all));
        assertEquals(Outcome.CRYPT_MISMATCH, outcome6(REQUESTER6, 41234, 43, 0));
        assertNothingSent();

        // A required layer only needs the other side's support; the wake has the requester's bits, the answer the
        // target's with 0x80
        assertEquals(NatCallbackService.Outcome.FOREIGN_WOKEN, ask6(REQUESTER6, 41234, 43, 0x01));
        assertEquals(0x01, wakes(43).getFirst().data()[29]);
        assertEquals(0x87, udp.getLast().datagram()[12] & 0xFF);
        assertEquals(NatCallbackService.Outcome.FOREIGN_WOKEN, ask6(REQUESTER6, 41235, 43, 0xF8 | all));
        assertEquals(all, wakes(43).getLast().data()[29], "the three crypt bits only");
        assertEquals(NatCallbackService.Outcome.FOREIGN_WOKEN, ask6(REQUESTER6, 41234, 42, 0x03));
        assertEquals(0, udp.getLast().datagram()[12], "a target without the layer");
    }

    @Test
    void overIpv6ARepeatedRequestWakesOnce() {
        service.onKeepalive6(TARGET_ID, ip(TARGET6), 51234);
        assertEquals(Outcome.WOKEN, outcome6(REQUESTER6, 41234, TARGET_ID, 0));
        assertEquals(Outcome.IN_FLIGHT, outcome6(REQUESTER6, 41234, TARGET_ID, 0));
        assertEquals(1, tcp.size());
        assertEquals(1, udp.size());
        assertEquals(Outcome.WOKEN, outcome6(REQUESTER6, 41235, TARGET_ID, 0), "another endpoint, another request");
        advance(1_200);
        assertEquals(Outcome.IN_FLIGHT, outcome6(REQUESTER6, 41234, TARGET_ID, 0), "still being answered");
        advance(1_800);
        assertEquals(Outcome.WOKEN, outcome6(REQUESTER6, 41234, TARGET_ID, 0), "the first is over");
    }

    @Test
    void overIpv6TheRateIsPerSlash64() {
        for (int i = 0; i < 10; i++) {
            assertEquals(Outcome.UNKNOWN_TARGET, outcome6("2001:db8:1111:1::" + (1 + i), 41234, 1000 + i, 0));
        }
        assertEquals(Outcome.RATE_LIMITED, outcome6("2001:db8:1111:1:ffff::1", 41234, 2000, 0));
        assertEquals(Outcome.UNKNOWN_TARGET, outcome6("2001:db8:1111:2::1", 41234, 2000, 0), "another /64");
        now.addAndGet(1_000);
        assertEquals(Outcome.UNKNOWN_TARGET, outcome6("2001:db8:1111:1::1", 41234, 2001, 0));
        assertEquals(Outcome.RATE_LIMITED, outcome6("2001:db8:1111:1::1", 41234, 2002, 0));
    }

    @Test
    void overIpv6ASlash48NamesAtMostSixtyTargetsInTenMinutes() {
        service.onKeepalive6(TARGET_ID, ip(TARGET6), 51234);
        for (int i = 0; i < 60; i++) {
            assertEquals(Outcome.UNKNOWN_TARGET,
                    outcome6("2001:db8:2222:" + Integer.toHexString(i) + "::1", 41234, 5000 + i, 0));
        }
        assertEquals(Outcome.TOO_MANY_TARGETS, outcome6("2001:db8:2222:99::1", 41234, TARGET_ID, 0));
        assertEquals(Outcome.UNKNOWN_TARGET, outcome6("2001:db8:2222:99::1", 41234, 5000, 0), "already named");
        assertTrue(tcp.isEmpty());
        assertTrue(udp.isEmpty());
        assertEquals(Outcome.WOKEN, outcome6("2001:db8:2223:99::1", 41234, TARGET_ID, 0), "another /48");

        advance(CrossServerCallback.TARGET_WINDOW_MS);
        assertEquals(0, service.crossServer().trackedSources(), "nothing left to remember");
        service.onKeepalive6(TARGET_ID, ip(TARGET6), 51234);
        assertEquals(Outcome.WOKEN, outcome6("2001:db8:2222:99::1", 41234, TARGET_ID, 0));
    }

    @Test
    void theWakesOfATargetAreSharedByBothFamilies() {
        service.onKeepalive6(TARGET_ID, ip(TARGET6), 51234);
        for (int i = 0; i < 3; i++) {
            assertEquals(Outcome.WOKEN, askOutcome(ip("192.0.2." + (20 + i)), 4672, TARGET_ID, 0));
            assertEquals(Outcome.WOKEN, outcome6("2001:db8:444" + i + "::1", 41234, TARGET_ID, 0));
        }
        int answers = udp.size();
        assertEquals(Outcome.TARGET_RATE_LIMITED, outcome6("2001:db8:4449::1", 41234, TARGET_ID, 0));
        assertEquals(Outcome.TARGET_RATE_LIMITED, askOutcome(ip("192.0.2.30"), 4672, TARGET_ID, 0));
        assertEquals(6, tcp.size());
        assertEquals(answers, udp.size());
        now.addAndGet(CrossServerCallback.WAKE_WINDOW_MS);
        assertEquals(Outcome.WOKEN, outcome6("2001:db8:4449::1", 41234, TARGET_ID, 0));
    }

    @Test
    void theWakesOfTheServerAreSharedByBothFamilies() {
        for (int i = 0; i < CrossServerCallback.GLOBAL_BURST; i++) {
            long id = 100 + i;
            login(ip("198.51.101." + i), id, hash(i), EXTENSION);
            assertEquals(Outcome.WOKEN, askOutcome(ip("192.0.3." + i), 4672, id, 0));
        }
        service.onKeepalive6(TARGET_ID, ip(TARGET6), 51234);
        assertEquals(Outcome.BUSY, outcome6(REQUESTER6, 41234, TARGET_ID, 0));
        assertTrue(wakes(TARGET_ID).isEmpty());
        assertTrue(udp.isEmpty());
        now.addAndGet(CrossServerCallback.GLOBAL_REFILL_MS);
        assertEquals(Outcome.WOKEN, outcome6(REQUESTER6, 41234, TARGET_ID, 0));
    }

    @Test
    void manyIpv6SourcesDoNotCrowdOutTheIpv4Ones() {
        for (int i = 0; i < CrossServerCallback.MAX_TRACKED; i++) {
            assertEquals(Outcome.UNKNOWN_TARGET,
                    outcome6("2001:db9:" + Integer.toHexString(i) + "::1", 41234, 12345, 0));
        }
        assertEquals(Outcome.RATE_LIMITED, outcome6(REQUESTER6, 41234, 12345, 0), "bounded");
        assertEquals(2 * CrossServerCallback.MAX_TRACKED, service.crossServer().trackedSources());
        assertEquals(Outcome.WOKEN, askOutcome(requesterIp, 4672, TARGET_ID, 0));
    }

    @Test
    void anIpv6RequestLeavesTheIpv4OnesWaiting() {
        service.onKeepalive6(TARGET_ID, ip(TARGET6), 51234);
        assertEquals(Outcome.WOKEN, outcome6(REQUESTER6, 41234, TARGET_ID, 0));
        for (int i = 0; i < 4; i++) {
            assertEquals(Outcome.WOKEN, askOutcome(ip("192.0.2." + (40 + i)), 4672, TARGET_ID, 0));
        }
        assertEquals(5, service.crossServer().inFlight(), "the IPv6 one is not among the four that may wait");
        assertEquals(1, udp.size());

        // An IPv6 0x9F answers no IPv4 requester; the IPv4 one answers those four, with the bytes of before
        service.onKeepalive6(TARGET_ID, ip(TARGET6), 51235);
        assertEquals(1, udp.size());
        service.onKeepalive(TARGET_ID, targetIp, 40000);
        assertEquals(5, udp.size());
        for (Udp answer : udp.subList(1, 5)) {
            assertEquals(2 + 27, answer.datagram().length);
            assertEquals(4, answer.to().address().getAddress().length);
        }
        advance(1_200);
        assertEquals(10, udp.size(), "one copy each");
        advance(1_800);
        assertEquals(15, udp.size());
        assertEquals(0, service.crossServer().inFlight());
        assertEquals(5L, crossServerStats().get("answers"));
        assertEquals(1L, crossServerStats().get("answers_ipv6"));
        assertEquals(1L, crossServerStats().get("wakes_ipv6"));
    }

    @SuppressWarnings("unchecked")
    Map<String, Long> crossServerStats() {
        return (Map<String, Long>) service.stats().get("crossServer");
    }
}
