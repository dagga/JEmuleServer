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


package org.jemule.network.natt;

import org.jemule.core.ClientState;
import org.jemule.network.Packet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.DatagramSocket;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;
import java.util.function.Predicate;

/**
 * Cross-server NAT callback, over IPv4 and over IPv6.
 * <p>
 * Over IPv4 (ed2k-server 0.9.86, andrey23127/ed2k-server#40; aMule master a6d6290be0, docs/NAT_T_Protocol.md
 * "Cross-server NAT callback"; eNode-go ed2k/natcallback.go; doc/nat-callback-cross-server.md): a client logged in to
 * another server, which learnt a LowID source and its server by source exchange, asks this server to wake that LowID:
 * <ol>
 *   <li>requester to this server, UDP, server-key obfuscated: OP_NAT_CALLBACKREQUEST (0xA6)
 *       {@code <target ID 4><0 4>[<crypt 1>[<hash 16>]]}. The key is derived from the sender's IP, so a request that
 *       decodes proves its address; its source port is the requester's endpoint;</li>
 *   <li>this server to the target, TCP: OP_NAT_CALLBACKREQUESTED (0x37)
 *       {@code <requester IP 4><requester UDP port 2><0 4><crypt 1>}, and the requester's hash to a
 *       target with the extension when both use the crypt layer (JEmuleServer#154);</li>
 *   <li>this server to the requester, UDP, obfuscated with its key, from the port the request came to:
 *       OP_NAT_CALLBACKREQUESTED_UDP (0xA7) {@code <target IP 4><target UDP port 2><target ID 4><crypt 1><hash 16>},
 *       on the target's next OP_NATT_KEEPALIVE (0x9F), or after {@link #KEEPALIVE_WAIT_MS} with its last one; then
 *       again at +1.2 s and +3 s.</li>
 * </ol>
 * {@link NatCallbackService} checks the obfuscation and hands requester ID 0 here
 * ({@link NatCallbackService#handleForeignRequest}); the target's 0x9F reaches {@link #onTargetKeepalive} through
 * {@link NatCallbackService#onKeepalive}. Only the requesters of a target that announced ed2k-server's hole-punch
 * extension (SRVCAP_HOLEPUNCH_EXTENSION in CT_SERVER_FLAGS) get an answer: such a target answers a wake with its 0x9F
 * burst, punches and waits to be dialled. A Lugdunum-only target gets the 0x37 alone and dials the requester itself.
 * <p>
 * Over IPv6 (JEmuleServer#158, andrey23127/ed2k-server#70, eNode-go 0.5.45), for a target whose fresh IPv6 0x9F the
 * server holds ({@link NatCallbackService#freshKeepalive6}), whatever login bits it announced:
 * <ol>
 *   <li>the same 0xA6 with the requester's hash, which is required: {@code <target ID 4><0 4><crypt 1><hash 16>}. The
 *       key is the one of the sender's /64;</li>
 *   <li>this server to the target, always TCP: the 54-byte OP_LOWID_HOLEPUNCH_INFO (0x61) of the hole punch
 *       ({@link LowIdHolePunch#info}), with the peer's IPv4 and ports zero, the requester's hash, crypt options and
 *       IPv6 endpoint, role 1, the peer ID {@link #FOREIGN_V6_PEER_ID}, and the target's own IPv4 0x9F endpoint, zeros
 *       without a fresh one;</li>
 *   <li>this server to the requester, at once since the endpoint is known: 0xA7
 *       {@code <0 4><0 2><target ID 4><crypt 1><hash 16><target IPv6 16><target IPv6 UDP port 2>}, then again at
 *       +1.2 s and +3 s.</li>
 * </ol>
 * Every refusal is silent, so the path tells nobody who is online. The limits are ed2k-server's, which aMule's
 * requester stays under (a burst of 5, then one every 2 s, 30 targets in 10 minutes per server). Over IPv6 a source is
 * a /64 for the request rate and a /48 for the distinct targets; the wakes per target and the server's limits are
 * shared by both families.
 */
public final class CrossServerCallback {

    private static final Logger log = LoggerFactory.getLogger(CrossServerCallback.class);

    /** Requests per source IPv4 or IPv6 /64: a burst of 10, then one a second (ed2k-server). */
    static final int ADDRESS_BURST = 10;
    static final long ADDRESS_REFILL_MS = 1_000;
    /**
     * Distinct target IDs per source IPv4 or IPv6 /48 in {@link #TARGET_WINDOW_MS}, known or not: stops a sweep over
     * LowIDs. A /48 because one subscriber may hold many /64s (ed2k-server#70).
     */
    static final int TARGETS_PER_ADDRESS = 60;
    static final long TARGET_WINDOW_MS = 600_000;
    /**
     * Wakes (0x37, or 0x61 over IPv6) per target in {@link #WAKE_WINDOW_MS}, both families together: nobody can flood a
     * client with notices. A wake also takes a token from the target's same-server notice rate.
     */
    static final int WAKES_PER_TARGET = 6;
    static final long WAKE_WINDOW_MS = 60_000;
    /** Wakes for the whole server: a burst of 100, then 20 a second, whatever the number of source IPs. */
    static final int GLOBAL_BURST = 100;
    static final long GLOBAL_REFILL_MS = 50;
    /** How long a request waits for the target's next 0x9F (ed2k-server, eNode-go: 3 s). */
    static final long KEEPALIVE_WAIT_MS = 3_000;
    /** Copies of an answer after the first, as ed2k-server and eNode-go: the requester ignores the later ones. */
    static final long[] RESEND_OFFSETS_MS = {1_200, 3_000};
    /** Requesters waiting for one target; the oldest is dropped (eNode-go natForeignMaxPerTarget). */
    static final int MAX_WAITING_PER_TARGET = 4;
    /** Requests waiting or being answered, for the whole server. */
    static final int MAX_IN_FLIGHT = 1_024;
    /**
     * Sources (IPv4, /64 and /48 apart) and targets whose limits are tracked; a new one beyond is refused until older
     * ones expire.
     */
    static final int MAX_TRACKED = 8_192;
    private static final long PRUNE_EVERY_MS = 10_000;

    /**
     * Peer ID of an IPv6 wake: no LowID, so that the target matches it to no 0x60 of its own (ed2k-server; eMuleQt may
     * match 0).
     */
    static final long FOREIGN_V6_PEER_ID = 0xFFFFFFFFL;
    /** Body of the 0xA7 over IPv6: the 27 bytes of the IPv4 one, then the target's IPv6 address and UDP port. */
    static final int ANSWER_V6_LENGTH = 45;

    /** Crypt options, CT_SERVER_FLAGS bits 9-11 shifted down: crypt layer supported, requested, required. */
    static final int CRYPT_SUPPORT = 0x01;
    static final int CRYPT_REQUEST = 0x02;
    static final int CRYPT_REQUIRE = 0x04;
    /** Set in the answer's crypt byte (Lugdunum's meaning): both sides support the crypt layer and one asks for it. */
    static final int CRYPT_USE_LAYER = 0x80;

    /** What became of a request: one counter each. */
    public enum Outcome {
        /** Woken; its requester waits for the target's endpoint, or over IPv6 has it already. */
        WOKEN,
        /** Woken; a Lugdunum-only target, whose requester gets no answer (it dials the requester itself). */
        WOKEN_WITHOUT_ANSWER,
        /** Over IPv6, without the requester's user hash or with one of zeros. */
        NO_HASH,
        /** Refused by the IP filter. */
        BLOCKED,
        /** Over the request rate of the source IPv4 or /64. */
        RATE_LIMITED,
        /** Over the distinct targets of the source IPv4 or /48. */
        TOO_MANY_TARGETS,
        /** No such LowID here, or it did not opt in to the NAT callback. */
        UNKNOWN_TARGET,
        /** Over IPv6, a target without a fresh IPv6 0x9F: it cannot be reached there. */
        NO_IPV6_ENDPOINT,
        /** One side requires the crypt layer and the other cannot use it. */
        CRYPT_MISMATCH,
        /** The same requester endpoint already waits for this target, or is being answered. */
        IN_FLIGHT,
        /** Over the target's wakes. */
        TARGET_RATE_LIMITED,
        /** Over the server's wakes or requests in flight. */
        BUSY;

        /** Whether the target was woken. */
        public boolean woken() {
            return this == WOKEN || this == WOKEN_WITHOUT_ANSWER;
        }
    }

    /** One request in flight, per requester endpoint and target. */
    private static final class Pending {
        final UdpEndpoint requester;
        final long targetId;
        final NatCallbackService.Session target;
        final int requesterCrypt;
        /** The server socket the request reached: the answer leaves from it. */
        final DatagramSocket socket;
        final long waitUntil;
        /** The 0xA7 datagram once answered, null while waiting for the target's 0x9F. */
        byte[] answer;
        final ArrayDeque<Long> resends = new ArrayDeque<>();

        Pending(UdpEndpoint requester, NatCallbackService.Session target, int requesterCrypt, DatagramSocket socket,
                long waitUntil) {
            this.requester = requester;
            this.targetId = target.lowId;
            this.target = target;
            this.requesterCrypt = requesterCrypt;
            this.socket = socket;
            this.waitUntil = waitUntil;
        }
    }

    private record Key(UdpEndpoint requester, long targetId) {
    }

    /** A token bucket. */
    private static final class Bucket {
        final int burst;
        final long refillMs;
        int tokens;
        long refilledAt;

        Bucket(int burst, long refillMs, long now) {
            this.burst = burst;
            this.refillMs = refillMs;
            this.tokens = burst;
            this.refilledAt = now;
        }

        boolean take(long now) {
            long earned = (now - refilledAt) / refillMs;
            if (earned > 0) {
                tokens = (int) Math.min(burst, tokens + earned);
                refilledAt += earned * refillMs;
            }
            if (tokens == 0) return false;
            tokens--;
            return true;
        }

        boolean full(long now) {
            return tokens + (now - refilledAt) / refillMs >= burst;
        }
    }

    private final NatCallbackService service;
    private final Predicate<InetAddress> blocked;
    private final LongSupplier clock;
    private final Map<Key, Pending> inFlight = new LinkedHashMap<>();
    private final Map<InetAddress, Bucket> addressRates = new HashMap<>();
    /** Per source IP: target ID to the last time it was named. */
    private final Map<InetAddress, LinkedHashMap<Long, Long>> addressTargets = new HashMap<>();
    /** The same per IPv6 /64 and per /48, apart: IPv6 prefixes are plenty, and must not crowd the IPv4 sources out. */
    private final Map<Long, Bucket> rates64 = new HashMap<>();
    private final Map<Long, LinkedHashMap<Long, Long>> targets48 = new HashMap<>();
    /** Per target ID: the times of its last wakes. */
    private final Map<Long, ArrayDeque<Long>> targetWakes = new HashMap<>();
    private final Bucket globalRate;
    private long prunedAt;
    private final Map<Outcome, AtomicLong> outcomes = new EnumMap<>(Outcome.class);
    private final AtomicLong answers = new AtomicLong();
    private final AtomicLong wakesWithHash = new AtomicLong();
    private final AtomicLong wakesIpv6 = new AtomicLong();
    private final AtomicLong answersIpv6 = new AtomicLong();

    CrossServerCallback(NatCallbackService service, Predicate<InetAddress> blocked, LongSupplier clock) {
        this.service = service;
        this.blocked = blocked;
        this.clock = clock;
        long now = clock.getAsLong();
        this.globalRate = new Bucket(GLOBAL_BURST, GLOBAL_REFILL_MS, now);
        this.prunedAt = now;
        for (Outcome o : Outcome.values()) outcomes.put(o, new AtomicLong());
    }

    /**
     * An OP_NAT_CALLBACKREQUEST with requester ID 0, already known to be server-key obfuscated (which proves its
     * source address).
     *
     * @param targetId the LowID to wake
     * @param crypt    the requester's crypt options, {@code (CT_SERVER_FLAGS >> 9) & 7}, 0 if it sent none
     * @param from     source address of the request: the requester's endpoint with {@code port}, 1 to 65535
     * @param socket   the server socket it reached, which the answer leaves from
     */
    public Outcome onRequest(long targetId, int crypt, InetAddress from, int port, DatagramSocket socket) {
        return onRequest(targetId, crypt, null, from, port, socket);
    }

    /**
     * {@link #onRequest(long, int, InetAddress, int, DatagramSocket)} with the requester's user hash, sent after the
     * crypt byte (JEmuleServer#154), null if absent. An IPv6 request needs it.
     */
    public Outcome onRequest(long targetId, int crypt, byte[] requesterHash, InetAddress from, int port,
                             DatagramSocket socket) {
        Outcome outcome = from instanceof Inet6Address
                ? admitIpv6(targetId, crypt & 0x07, requesterHash, from, port, socket)
                : admit(targetId, crypt, requesterHash, from, port, socket);
        outcomes.get(outcome).incrementAndGet();
        if (outcome == Outcome.WOKEN || outcome == Outcome.WOKEN_WITHOUT_ANSWER) {
            log.debug("Cross-server NAT callback: {}:{} woke {} ({})", from.getHostAddress(), port, targetId, outcome);
        } else {
            log.debug("Cross-server NAT callback from {}:{} for {} refused: {}", from.getHostAddress(), port, targetId,
                    outcome);
        }
        return outcome;
    }

    private Outcome admit(long targetId, int crypt, byte[] requesterHash, InetAddress from, int port,
                          DatagramSocket socket) {
        if (blocked.test(from)) return Outcome.BLOCKED;
        // Not refused when a client is logged in here from the same address (eNode-go does): two clients behind one
        // NAT on two servers is ordinary, and ed2k-server forwards such requests (ed2k-server#40, 0.9.87 numbers)
        UdpEndpoint requester = new UdpEndpoint(from, port);
        NatCallbackService.Session target;
        byte[] wake;
        boolean answered;
        synchronized (this) {
            long now = clock.getAsLong();
            pruneIfDue(now);
            if (!allowRequest(addressRates, from, now)) return Outcome.RATE_LIMITED;
            if (!nameTarget(addressTargets, from, targetId, now)) return Outcome.TOO_MANY_TARGETS;

            // A logged-in LowID of this server that opted in to the callback (0x1000). A client with the hole punch
            // alone has a session too, but never asked for a 0x37: refused, as on the same-server path
            target = targetId >= 1 && targetId <= 0x00FFFFFFL ? service.session(targetId) : null;
            if (target == null || !target.lugdunum) return Outcome.UNKNOWN_TARGET;
            int targetCrypt = target.client.cryptOptions();
            // A target with the extension gets its requester's dial, obfuscated with the hash of the answer; a
            // Lugdunum-only one dials the requester itself, without the requester's hash (ed2k-server README,
            // eNode-go): its requester gets nothing
            answered = (target.client.serverCaps() & ClientState.SRVCAP_HOLEPUNCH_EXTENSION) != 0;
            if (!cryptCompatible(answered, crypt, targetCrypt)) return Outcome.CRYPT_MISMATCH;
            long requesterIp = ClientState.ipToLong(from);
            // The wake carries the requester's crypt options as it sent them and requester ID 0. An extension
            // target also gets the requester's hash when it sent one, to key its punches; a Lugdunum-only target
            // gets exactly the same-server notice without a hash (NatCallbackService#notice)
            wake = answered ? wake(requesterIp, port, crypt, requesterHash, targetCrypt)
                    : NatCallbackService.notice(requesterIp, port, 0, crypt, null, targetCrypt);
            if (wake == null) return Outcome.CRYPT_MISMATCH;
            Key key = new Key(requester, targetId);
            if (inFlight.containsKey(key)) return Outcome.IN_FLIGHT;
            if (!allowWake(targetId, now)) return Outcome.TARGET_RATE_LIMITED;
            if (answered && inFlight.size() >= MAX_IN_FLIGHT) return Outcome.BUSY;
            if (!globalRate.take(now)) return Outcome.BUSY;
            if (!target.asTarget.tryTake(now)) return Outcome.TARGET_RATE_LIMITED;
            if (answered) {
                dropOldestWaiting(targetId);
                inFlight.put(key, new Pending(requester, target, crypt, socket, now + KEEPALIVE_WAIT_MS));
            }
        }
        if (wake.length > 11) wakesWithHash.incrementAndGet();
        deliverWake(target, wake);
        return answered ? Outcome.WOKEN : Outcome.WOKEN_WITHOUT_ANSWER;
    }

    /**
     * A request over IPv6 (JEmuleServer#158), checked in the order of ed2k-server's handle_foreign_v6, then against the
     * limits of the IPv4 path. The target needs no login bit: its IPv6 0x9F says that it reads the 54-byte 0x61.
     */
    private Outcome admitIpv6(long targetId, int crypt, byte[] requesterHash, InetAddress from, int port,
                              DatagramSocket socket) {
        if (requesterHash == null || requesterHash.length != 16 || isZero(requesterHash)) return Outcome.NO_HASH;
        if (blocked.test(from)) return Outcome.BLOCKED;
        UdpEndpoint requester = new UdpEndpoint(from, port);
        long prefix64 = ByteBuffer.wrap(from.getAddress()).getLong();
        NatCallbackService.Session target;
        byte[] wake;
        Pending pending;
        synchronized (this) {
            long now = clock.getAsLong();
            pruneIfDue(now);
            if (!allowRequest(rates64, prefix64, now)) return Outcome.RATE_LIMITED;
            if (!nameTarget(targets48, prefix64 >>> 16, targetId, now)) return Outcome.TOO_MANY_TARGETS;

            target = targetId >= 1 && targetId <= 0x00FFFFFFL ? service.session(targetId) : null;
            if (target == null) return Outcome.UNKNOWN_TARGET;
            UdpEndpoint endpoint = service.freshKeepalive6(target);
            if (endpoint == null) return Outcome.NO_IPV6_ENDPOINT;
            // The requester gets the target's hash, as from an extension target over IPv4
            if (!cryptCompatible(true, crypt, target.client.cryptOptions())) return Outcome.CRYPT_MISMATCH;
            Key key = new Key(requester, targetId);
            if (inFlight.containsKey(key)) return Outcome.IN_FLIGHT;
            if (!allowWake(targetId, now)) return Outcome.TARGET_RATE_LIMITED;
            if (inFlight.size() >= MAX_IN_FLIGHT) return Outcome.BUSY;
            if (!globalRate.take(now)) return Outcome.BUSY;
            if (!target.asTarget.tryTake(now)) return Outcome.TARGET_RATE_LIMITED;
            // The target's own IPv4 endpoint goes along: some clients read zeros as "no fresh endpoint" and forget
            // the one they knew (#158, last comment)
            wake = LowIdHolePunch.info(new LowIdHolePunch.Endpoint(0, 0), 0, requesterHash, 1, FOREIGN_V6_PEER_ID,
                    crypt, service.freshKeepalive(target), requester);
            // Answered from the start, so it never counts among the requests waiting for an IPv4 0x9F
            pending = new Pending(requester, target, crypt, socket, now);
            setAnswer(pending, answerIpv6(target, crypt, endpoint), now);
            inFlight.put(key, pending);
            answersIpv6.incrementAndGet();
        }
        wakesIpv6.incrementAndGet();
        service.transport().sendTcp(target.client,
                new Packet(Packet.PROTOCOL_ED2K, NatOpcodes.OP_LOWID_HOLEPUNCH_INFO, wake));
        send(List.of(pending), "request");
        return Outcome.WOKEN;
    }

    /**
     * The target's 0x9F was accepted: its requesters waiting get its endpoint now.
     */
    void onTargetKeepalive(NatCallbackService.Session session, UdpEndpoint endpoint) {
        List<Pending> due = new ArrayList<>();
        synchronized (this) {
            if (inFlight.isEmpty()) return;
            long now = clock.getAsLong();
            for (Pending p : inFlight.values()) {
                if (p.answer == null && p.target == session) {
                    answer(p, endpoint, now);
                    due.add(p);
                }
            }
        }
        send(due, "keepalive");
    }

    /** Sends the answers of the requests whose wait ended, and the resends due. */
    void tick(long now) {
        List<Pending> due = new ArrayList<>();
        synchronized (this) {
            pruneIfDue(now);
            for (Iterator<Pending> it = inFlight.values().iterator(); it.hasNext(); ) {
                Pending p = it.next();
                if (p.answer == null) {
                    if (now < p.waitUntil) continue;
                    // No fresh 0x9F: the last one of the target's session, if any (ed2k-server, eNode-go fallback)
                    Optional<UdpEndpoint> last = service.endpointOf(p.target);
                    if (last.isEmpty()) {
                        it.remove();
                        log.debug("Cross-server NAT callback: no UDP endpoint of {} for {}", p.targetId, p.requester);
                        continue;
                    }
                    answer(p, last.get(), now);
                    due.add(p);
                } else if (!p.resends.isEmpty() && now >= p.resends.peekFirst()) {
                    p.resends.pollFirst();
                    due.add(p);
                    if (p.resends.isEmpty()) it.remove();
                }
            }
        }
        send(due, "timer");
    }

    /** Builds the 0xA7 for {@code p}; the caller sends it. */
    private void answer(Pending p, UdpEndpoint endpoint, long now) {
        ByteBuffer a = ByteBuffer.allocate(2 + 27).order(ByteOrder.LITTLE_ENDIAN);
        a.put(Packet.PROTOCOL_ED2K);
        a.put(NatOpcodes.OP_NAT_CALLBACKREQUESTED_UDP);
        a.putInt((int) ClientState.ipToLong(endpoint.address()));
        a.putShort((short) endpoint.port());
        a.putInt((int) p.targetId);
        a.put((byte) answerCrypt(p.target.client.cryptOptions(), p.requesterCrypt));
        a.put(p.target.client.userHash(), 0, 16);
        setAnswer(p, a.array(), now);
        log.debug("Cross-server NAT callback: endpoint {} of {} to {}", endpoint, p.targetId, p.requester);
    }

    /** Gives {@code p} its answer, sent by the caller now and by {@link #tick} twice more. */
    private void setAnswer(Pending p, byte[] answer, long now) {
        p.answer = answer;
        for (long offset : RESEND_OFFSETS_MS) p.resends.add(now + offset);
        answers.incrementAndGet();
    }

    /** The 0xA7 datagram over IPv6: the IPv4 one with address and port zero, then {@code target}'s {@code endpoint}. */
    private static byte[] answerIpv6(NatCallbackService.Session target, int requesterCrypt, UdpEndpoint endpoint) {
        return ByteBuffer.allocate(2 + ANSWER_V6_LENGTH).order(ByteOrder.LITTLE_ENDIAN)
                .put(Packet.PROTOCOL_ED2K)
                .put(NatOpcodes.OP_NAT_CALLBACKREQUESTED_UDP)
                .putInt(0)
                .putShort((short) 0)
                .putInt((int) target.lowId)
                .put((byte) answerCrypt(target.client.cryptOptions(), requesterCrypt))
                .put(target.client.userHash(), 0, 16)
                .put(endpoint.address().getAddress())
                .putShort((short) endpoint.port())
                .array();
    }

    private void send(List<Pending> due, String why) {
        for (Pending p : due) {
            try {
                // Obfuscated with the requester's server UDP key, from the socket the request reached
                service.transport().sendUdp(p.socket, p.requester, p.answer);
            } catch (RuntimeException e) {
                log.debug("Cross-server NAT callback answer to {} ({}) not sent: {}", p.requester, why, e.getMessage());
            }
        }
    }

    /**
     * The wake goes by UDP 0xA7 to the endpoint of the target's own 0xA6 when that one is less than
     * {@link NatCallbackService#UDP_FRESH_MS} old (aMule reads a requester-ID-0 0xA7 as a wake then; ed2k-server and
     * eNode-go do the same), by TCP 0x37 otherwise. aMule reads both from 10 bytes on
     * (LugdunumNatTraversal::ParseForwardedCallback).
     */
    private void deliverWake(NatCallbackService.Session target, byte[] wake) {
        NatCallbackService.Seen recent = target.request;
        long targetIp = ClientState.ipToLong(target.client.address());
        if (recent != null && recent.socket() != null && clock.getAsLong() - recent.at() < NatCallbackService.UDP_FRESH_MS
                && targetIp != 0 && ClientState.ipToLong(recent.endpoint().address()) == targetIp) {
            byte[] datagram = new byte[2 + wake.length];
            datagram[0] = Packet.PROTOCOL_ED2K;
            datagram[1] = NatOpcodes.OP_NAT_CALLBACKREQUESTED_UDP;
            System.arraycopy(wake, 0, datagram, 2, wake.length);
            service.transport().sendUdp(recent.socket(), recent.endpoint(), datagram);
            return;
        }
        service.transport().sendTcp(target.lowId,
                new Packet(Packet.PROTOCOL_ED2K, NatOpcodes.OP_NAT_CALLBACKREQUESTED, wake));
    }

    /**
     * The wake to an extension target, laid out as the same-server forward ({@link NatCallbackService#notice}):
     * {@code <requester IP 4><requester UDP port 2><0 4><crypt 1><user hash 16>} with 0x80 set in {@code crypt} when
     * the requester sent its hash, both sides support the crypt layer and one asks for it (aMule and eMuleQt read the
     * hash from 27 bytes on). Otherwise {@link #wake(long, int, int)}: a pair accepted without the hash is not refused.
     */
    static byte[] wake(long requesterIp, int port, int crypt, byte[] requesterHash, int targetCrypt) {
        if (requesterHash != null && requesterHash.length == 16 && !isZero(requesterHash)) {
            byte[] withHash = NatCallbackService.notice(requesterIp, port, 0, crypt, requesterHash, targetCrypt);
            if (withHash != null && withHash.length > 11) return withHash;
        }
        return wake(requesterIp, port, crypt);
    }

    private static boolean isZero(byte[] hash) {
        for (byte b : hash) if (b != 0) return false;
        return true;
    }

    /** The wake to an extension target without the requester's hash: {@code <requester IP 4><UDP port 2><0 4><crypt 1>}. */
    static byte[] wake(long requesterIp, int port, int crypt) {
        return ByteBuffer.allocate(11).order(ByteOrder.LITTLE_ENDIAN)
                .putInt((int) requesterIp).putShort((short) port).putInt(0).put((byte) (crypt & 0x07)).array();
    }

    /**
     * The crypt byte of the answer: the target's options, with 0x80 when both sides support the crypt layer and one
     * asks for it (Lugdunum's meaning, ed2k-server 0.9.86).
     */
    static int answerCrypt(int targetCrypt, int requesterCrypt) {
        boolean both = (targetCrypt & CRYPT_SUPPORT) != 0 && (requesterCrypt & CRYPT_SUPPORT) != 0;
        boolean asked = ((targetCrypt | requesterCrypt) & CRYPT_REQUEST) != 0;
        return (targetCrypt & 0x07) | (both && asked ? CRYPT_USE_LAYER : 0);
    }

    /**
     * ed2k-server 0.9.87 and eNode-go: when the requester gets an answer, it dials with the target's hash, so a side
     * that requires the crypt layer only needs the other to support it. Otherwise the target dials without the
     * requester's hash, so neither side may require it.
     */
    static boolean cryptCompatible(boolean answered, int requesterCrypt, int targetCrypt) {
        if (!answered) return ((requesterCrypt | targetCrypt) & CRYPT_REQUIRE) == 0;
        boolean requesterBlocks = (requesterCrypt & CRYPT_REQUIRE) != 0
                && (targetCrypt & CRYPT_SUPPORT) == 0;
        boolean targetBlocks = (targetCrypt & CRYPT_REQUIRE) != 0
                && (requesterCrypt & CRYPT_SUPPORT) == 0;
        return !requesterBlocks && !targetBlocks;
    }

    /** Takes one request from the allowance of {@code source}, an IPv4 address or an IPv6 /64. */
    private static <K> boolean allowRequest(Map<K, Bucket> rates, K source, long now) {
        Bucket rate = rates.get(source);
        if (rate == null) {
            if (rates.size() >= MAX_TRACKED) return false;
            rate = new Bucket(ADDRESS_BURST, ADDRESS_REFILL_MS, now);
            rates.put(source, rate);
        }
        return rate.take(now);
    }

    /** Counts {@code targetId} among those named by {@code source}, an IPv4 address or an IPv6 /48. */
    private static <K> boolean nameTarget(Map<K, LinkedHashMap<Long, Long>> targets, K source, long targetId,
                                          long now) {
        LinkedHashMap<Long, Long> named = targets.get(source);
        if (named == null) {
            if (targets.size() >= MAX_TRACKED) return false;
            named = new LinkedHashMap<>();
            targets.put(source, named);
        }
        named.values().removeIf(at -> now - at >= TARGET_WINDOW_MS);
        if (!named.containsKey(targetId) && named.size() >= TARGETS_PER_ADDRESS) return false;
        named.remove(targetId);
        named.put(targetId, now);
        return true;
    }

    private boolean allowWake(long targetId, long now) {
        ArrayDeque<Long> wakes = targetWakes.get(targetId);
        if (wakes == null) {
            if (targetWakes.size() >= MAX_TRACKED) return false;
            wakes = new ArrayDeque<>();
            targetWakes.put(targetId, wakes);
        }
        while (!wakes.isEmpty() && now - wakes.peekFirst() >= WAKE_WINDOW_MS) wakes.pollFirst();
        if (wakes.size() >= WAKES_PER_TARGET) return false;
        wakes.addLast(now);
        return true;
    }

    private void dropOldestWaiting(long targetId) {
        int waiting = 0;
        Key oldest = null;
        for (Map.Entry<Key, Pending> e : inFlight.entrySet()) {
            if (e.getValue().targetId == targetId && e.getValue().answer == null) {
                if (oldest == null) oldest = e.getKey();
                waiting++;
            }
        }
        if (waiting >= MAX_WAITING_PER_TARGET) inFlight.remove(oldest);
    }

    private void pruneIfDue(long now) {
        if (now - prunedAt < PRUNE_EVERY_MS) return;
        prunedAt = now;
        addressRates.values().removeIf(b -> b.full(now));
        rates64.values().removeIf(b -> b.full(now));
        pruneTargets(addressTargets, now);
        pruneTargets(targets48, now);
        targetWakes.values().removeIf(wakes -> {
            while (!wakes.isEmpty() && now - wakes.peekFirst() >= WAKE_WINDOW_MS) wakes.pollFirst();
            return wakes.isEmpty();
        });
    }

    private static void pruneTargets(Map<?, LinkedHashMap<Long, Long>> targets, long now) {
        targets.values().removeIf(named -> {
            named.values().removeIf(at -> now - at >= TARGET_WINDOW_MS);
            return named.isEmpty();
        });
    }

    /** Sources whose limits are tracked, both families. */
    synchronized int trackedSources() {
        return addressRates.size() + addressTargets.size() + rates64.size() + targets48.size();
    }

    /** How many requests ended with {@code outcome}. */
    public long count(Outcome outcome) {
        return outcomes.get(outcome).get();
    }

    /** Answers given to requesters over IPv4 and IPv6, resends not counted. */
    public long answers() {
        return answers.get();
    }

    /** IPv4 wakes that carried the requester's user hash (JEmuleServer#154); an IPv6 one always does. */
    public long wakesWithHash() {
        return wakesWithHash.get();
    }

    /** Wakes for a request over IPv6 (JEmuleServer#158), among those of {@link Outcome#WOKEN}. */
    public long wakesIpv6() {
        return wakesIpv6.get();
    }

    /** Answers given over IPv6, among {@link #answers}. */
    public long answersIpv6() {
        return answersIpv6.get();
    }

    /** Requests waiting for the target's 0x9F or being answered. */
    public synchronized int inFlight() {
        return inFlight.size();
    }
}
