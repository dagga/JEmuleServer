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


package org.jemule.network;

import org.jemule.core.FileIndex;
import org.jemule.core.FileMetadata;
import org.jemule.core.ServerThreads;
import org.jemule.network.handler.FoundSource;
import org.jemule.security.FakeFileDetector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.InetAddress;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * Relay mode: this server uses the index of another eD2K server (the relay server, {@code relayServer}) and feeds it
 * ({@link RelayFeed}). It keeps its own Kad node, peer servers and clients; the clients get the relay server in their
 * server list at login, and their searches and source requests, and the UDP global searches of other servers'
 * clients, are played on the relay server through client sessions of this server (TCP, LowID). The answers return
 * to them; the local index only answers while the relay server cannot be reached.
 */
public final class ServerRelay implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(ServerRelay.class);
    /** Nickname of the relay sessions; they share one user hash. */
    public static final String CLIENT_NAME = "JEmuleServer relay";
    /** Searches played on the relay server at the same time: one session each. */
    static final int SESSIONS = 4;
    /**
     * Requests waiting for a free session, searches and source requests together: the ones above stay local. Without
     * a bound, the source requests of the clients piled up whenever the relay server answered slower than they came
     * (790,000 waiting, 350 MB, before an OutOfMemoryError on a 560 MB heap).
     */
    static final int MAX_QUEUED = 64;
    /** Source requests waiting at most: the room left above them is kept for the searches, which a client waits for. */
    static final int MAX_QUEUED_SOURCES = 32;
    /** Pages of 300 results asked per client search: the first answer and two "More", as an eMule client would. */
    public static final int MAX_PAGES = 3;
    /** Time a login, a search or a page may take. */
    static final int ANSWER_TIMEOUT = 10_000;
    /** Time without a new session after the relay server could not be reached or warned. */
    static final long RETRY_AFTER = 30_000;
    /** Time a request may wait for a free session: older, its client has moved on and it is dropped. */
    static final long MAX_WAIT = ANSWER_TIMEOUT;
    /** Time between two warnings of a busy relay server. */
    private static final long BUSY_WARNING_EVERY = 60_000;
    private static final int MAX_QUERY_BYTES = 1024;

    /** Opens a session on the relay server (a fake one in the tests). */
    interface Connector {
        Session open(ServerGossip.Endpoint endpoint, byte[] userHash) throws IOException;
    }

    /** A logged-in session on the relay server. */
    interface Session extends AutoCloseable {
        ServerUpdateSession.Answer search(byte[] tree) throws IOException;

        ServerUpdateSession.Answer more() throws IOException;

        byte[] sources(byte[] request) throws IOException;

        @Override
        void close();
    }

    private final Supplier<String> relayServer;
    private final FileIndex fileIndex;
    private final FakeFileDetector fakeDetector;
    private final Connector connector;
    private final LongSupplier clock;
    private final ThreadPoolExecutor executor;
    /** Source requests waiting in {@link #executor}, not started yet. */
    private final AtomicInteger queuedSources = new AtomicInteger();
    private final ConcurrentLinkedQueue<Session> idle = new ConcurrentLinkedQueue<>();
    private final byte[] userHash = userHash();
    private volatile boolean running = true;
    private volatile long retryAt;
    private volatile String parsedFrom;
    private volatile ServerGossip.Endpoint endpoint;
    /** Servers banned by the administrator: a banned relay server is not used, relay mode is off while it is. */
    private volatile java.util.function.Predicate<InetAddress> banned = address -> false;

    private final AtomicLong searches = new AtomicLong();
    private final AtomicLong pages = new AtomicLong();
    private final AtomicLong results = new AtomicLong();
    private final AtomicLong sourceRequests = new AtomicLong();
    private final AtomicLong sourcesFound = new AtomicLong();
    private final AtomicLong failures = new AtomicLong();
    private final AtomicLong announced = new AtomicLong();
    private final AtomicLong rejected = new AtomicLong();
    private final AtomicLong expired = new AtomicLong();
    private final AtomicLong lastBusyWarning = new AtomicLong(Long.MIN_VALUE);

    ServerRelay(Supplier<String> relayServer, FileIndex fileIndex, FakeFileDetector fakeDetector) {
        this(relayServer, fileIndex, fakeDetector, (endpoint, hash) -> {
            ServerUpdateSession session = ServerUpdateSession.open(endpoint, hash, CLIENT_NAME, ANSWER_TIMEOUT);
            return new Session() {
                public ServerUpdateSession.Answer search(byte[] tree) throws IOException {
                    return session.search(tree);
                }

                public ServerUpdateSession.Answer more() throws IOException {
                    return session.more();
                }

                public byte[] sources(byte[] request) throws IOException {
                    return session.sources(request);
                }

                public void close() {
                    session.close();
                }
            };
        }, System::currentTimeMillis);
    }

    ServerRelay(Supplier<String> relayServer, FileIndex fileIndex, FakeFileDetector fakeDetector,
                Connector connector, LongSupplier clock) {
        this.relayServer = relayServer;
        this.fileIndex = fileIndex;
        this.fakeDetector = fakeDetector;
        this.connector = connector;
        this.clock = clock;
        // A full queue rejects the request (AbortPolicy): submit answers it locally
        this.executor = new ThreadPoolExecutor(SESSIONS, SESSIONS, 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(MAX_QUEUED), ServerThreads.factory(ServerThreads.Tier.SEARCH, "relay"));
    }

    /** Tells which servers the administrator banned. */
    void setBanned(java.util.function.Predicate<InetAddress> banned) {
        this.banned = banned != null ? banned : address -> false;
    }

    /**
     * The relay server, or null when none is configured, its address does not resolve to IPv4, or the administrator
     * banned it.
     */
    ServerGossip.Endpoint endpoint() {
        ServerGossip.Endpoint relay = configuredEndpoint();
        return relay == null || banned.test(relay.address()) ? null : relay;
    }

    /** The relay server of the configuration, banned or not; null when none or not IPv4. */
    private ServerGossip.Endpoint configuredEndpoint() {
        String value = relayServer.get();
        if (value == null || value.isBlank()) return null;
        if (!value.equals(parsedFrom)) {
            ServerGossip.Endpoint parsed = null;
            try {
                int colon = value.lastIndexOf(':');
                parsed = new ServerGossip.Endpoint(InetAddress.getByName(value.substring(0, colon).trim()),
                        Integer.parseInt(value.substring(colon + 1).trim()));
            } catch (IOException | RuntimeException e) {
                log.warn("relayServer {} is not usable: {}", value, e.getMessage());
            }
            endpoint = parsed;
            parsedFrom = value;
        }
        return endpoint;
    }

    /** True while a relay server is configured (relay mode): the requests are played there. */
    public boolean active() {
        return running && endpoint() != null;
    }

    /** True when {@code address} is the configured relay server's, even banned: for the warning of a ban. */
    boolean isConfiguredRelayServer(InetAddress address) {
        ServerGossip.Endpoint relay = configuredEndpoint();
        return relay != null && relay.address().equals(address);
    }

    /** True when {@code address} is the relay server's: its own requests are never played back on it. */
    public boolean isRelayServer(InetAddress address) {
        ServerGossip.Endpoint relay = endpoint();
        return relay != null && relay.address().equals(address);
    }

    /**
     * The relay server as {@code <IP 4><port 2>}, for the OP_SERVERLIST sent to a client at login while
     * {@link #active()}; empty otherwise.
     */
    public byte[] announce() {
        if (!active()) return new byte[0];
        announced.incrementAndGet();
        return serverListEntry();
    }

    private byte[] serverListEntry() {
        ServerGossip.Endpoint relay = endpoint();
        if (relay == null) return new byte[0];
        byte[] ip = relay.address().getAddress();
        return new byte[]{ip[0], ip[1], ip[2], ip[3], (byte) relay.tcpPort(), (byte) (relay.tcpPort() >>> 8)};
    }

    /** The relay server as {@code IP:port}, for the messages to the clients. */
    public String describe() {
        ServerGossip.Endpoint relay = endpoint();
        return relay == null ? "" : relay.address().getHostAddress() + ":" + relay.tcpPort();
    }

    /**
     * Plays a search on the relay server while {@link #active()}; the future gets the clean files of up to
     * {@code maxPages} pages of 300, or null when the relay server could not answer: the local index answers then.
     *
     * @return null when the relay is not active
     */
    public CompletableFuture<List<FileMetadata>> forkSearch(byte[] searchTree, int maxPages) {
        if (!active() || searchTree == null || searchTree.length == 0 || searchTree.length > MAX_QUERY_BYTES) return null;
        searches.incrementAndGet();
        return submit(session -> search(session, searchTree, maxPages), null, false);
    }

    /**
     * Asks the relay server for the sources of a file while {@link #active()} (the payload of the client's
     * OP_GETSOURCES); the future gets its HighID sources, the only ones a client of this server can reach.
     *
     * @return null when the relay is not active
     */
    public CompletableFuture<List<FoundSource>> forkSources(byte[] request) {
        if (!active() || request == null || request.length < 20) return null;
        sourceRequests.incrementAndGet();
        return submit(session -> {
            List<FoundSource> found = highIds(session.sources(request));
            sourcesFound.addAndGet(found.size());
            return found;
        }, List.of(), true);
    }

    /**
     * {@code <hash 16><count 1>(<ID 4><port 2>)*}: the sources with an IP as ID. An IPv6 source record (ID
     * {@code 0xFFFFFFFF}, 16 more bytes, doc/ipv6.md) is never asked for, as this server does not send CT_MOD_IP_V6:
     * should one come, it and the records after it, no longer aligned, are dropped.
     */
    static List<FoundSource> highIds(byte[] foundSources) {
        List<FoundSource> sources = new ArrayList<>();
        if (foundSources == null || foundSources.length < 17) return sources;
        java.nio.ByteBuffer input = java.nio.ByteBuffer.wrap(foundSources).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        input.position(16);
        int count = Math.min(input.get() & 0xFF, input.remaining() / 6);
        for (int i = 0; i < count; i++) {
            long id = Integer.toUnsignedLong(input.getInt());
            int port = Short.toUnsignedInt(input.getShort());
            if (id == org.jemule.network.ipv6.Ipv6SourceService.SENTINEL_ID) break;
            if (id > 0x00FFFFFFL && port > 0) sources.add(new FoundSource(id, port, 0, null));
        }
        return sources;
    }

    /** One request on the relay server. */
    private interface Request<T> {
        T run(Session session) throws IOException;
    }

    /**
     * Queues a request for the next free session; answers {@code none} at once while the relay server is left alone
     * or when too many requests wait already.
     *
     * @param source a source request: at most {@link #MAX_QUEUED_SOURCES} of them wait
     */
    private <T> CompletableFuture<T> submit(Request<T> request, T none, boolean source) {
        long queuedAt = clock.getAsLong();
        if (queuedAt < retryAt) return CompletableFuture.completedFuture(none);
        if (source && queuedSources.incrementAndGet() > MAX_QUEUED_SOURCES) {
            queuedSources.decrementAndGet();
            return busy(none, queuedAt);
        }
        try {
            return CompletableFuture.supplyAsync(() -> {
                if (source) queuedSources.decrementAndGet();
                return start(request, none, queuedAt);
            }, executor);
        } catch (RejectedExecutionException e) {
            if (source) queuedSources.decrementAndGet();
            return busy(none, queuedAt);
        }
    }

    /** A request refused because too many wait: it stays local. */
    private <T> CompletableFuture<T> busy(T none, long now) {
        long count = rejected.incrementAndGet();
        long last = lastBusyWarning.get();
        if (now - last >= BUSY_WARNING_EVERY && lastBusyWarning.compareAndSet(last, now)) {
            log.warn("Relay server {} busy: {} requests waiting, {} kept local since the start", describe(),
                    executor.getQueue().size(), count);
        }
        return CompletableFuture.completedFuture(none);
    }

    /**
     * Plays a request taken from the queue, unless it waited too long (its client has given up) or the relay server
     * failed meanwhile (the requests queued before the failure would each open a new session).
     */
    private <T> T start(Request<T> request, T none, long queuedAt) {
        long now = clock.getAsLong();
        if (now - queuedAt > MAX_WAIT) {
            expired.incrementAndGet();
            return none;
        }
        if (now < retryAt) return none;
        return play(request, none);
    }

    /** Runs a request on an idle session, or a new one; a session the relay server closed is opened again once. */
    private <T> T play(Request<T> request, T none) {
        ServerGossip.Endpoint relay = endpoint();
        if (relay == null) return none;
        for (int attempt = 0; attempt < 2; attempt++) {
            Session session = idle.poll();
            boolean fresh = session == null;
            try {
                if (fresh) session = connector.open(relay, userHash);
                T answer = request.run(session);
                idle.add(session);
                return answer;
            } catch (IOException e) {
                if (session != null) session.close();
                if (fresh || e instanceof ServerUpdateSession.WarningException) {
                    failures.incrementAndGet();
                    retryAt = clock.getAsLong() + RETRY_AFTER;
                    log.warn("Relay server {} failed: {}; requests stay local for {} s", relay, e.getMessage(),
                            RETRY_AFTER / 1000);
                    return none;
                }
            }
        }
        return none;
    }

    /** The clean files of up to {@code maxPages} pages of a search. */
    private List<FileMetadata> search(Session session, byte[] searchTree, int maxPages) throws IOException {
        Map<String, FileMetadata> files = new LinkedHashMap<>();
        ServerUpdateSession.Answer answer = session.search(searchTree);
        for (int page = 1; ; page++) {
            pages.incrementAndGet();
            List<FileMetadata> decoded = ServerSearchBridge.decodeSearchResult(answer.payload(), true);
            if (decoded != null) {
                for (FileMetadata file : decoded) {
                    // The relay server does not know how many clients share it here: the higher count is shown. Not the
                    // sum, as it counts some of them already. A file without a source on either side is left out.
                    FileMetadata shared = fileIndex.withOnlineSources(file);
                    if (shared.sourceCount() > 0) files.putIfAbsent(shared.hash().toUpperCase(Locale.ROOT), shared);
                }
            }
            if (page >= maxPages || decoded == null || !ServerSearchBridge.moreAvailable(answer.payload())) break;
            answer = session.more();
        }
        List<FileMetadata> kept = clean(files.values());
        results.addAndGet(kept.size());
        return kept;
    }

    /** Files clean of child abuse and fakes: the only ones a client may see. */
    private List<FileMetadata> clean(java.util.Collection<FileMetadata> files) {
        List<FileMetadata> kept = new ArrayList<>();
        for (FileMetadata file : files) {
            if (fileIndex.isChildAbuse(file.hash(), file.name())) continue;
            if (fakeDetector != null && fakeDetector.isFake(file.hash(), file.name(), file.size())) continue;
            kept.add(file);
        }
        return kept;
    }

    private static byte[] userHash() {
        byte[] hash = new byte[16];
        new SecureRandom().nextBytes(hash);
        hash[5] = 14; // eMule's user hash markers
        hash[14] = 111;
        return hash;
    }

    /** Counters for the admin panel. */
    public Map<String, Object> stats() {
        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("server", describe());
        stats.put("active", active());
        stats.put("searches", searches.get());
        stats.put("pages", pages.get());
        stats.put("results", results.get());
        stats.put("sourceRequests", sourceRequests.get());
        stats.put("sourcesFound", sourcesFound.get());
        stats.put("failures", failures.get());
        stats.put("announcedLogins", announced.get());
        stats.put("sessions", idle.size());
        stats.put("queued", executor.getQueue().size());
        stats.put("rejected", rejected.get());
        stats.put("expired", expired.get());
        return stats;
    }

    /** Closes the idle sessions on the relay server, once the administrator banned it. */
    void closeIdleSessions() {
        Session session;
        while ((session = idle.poll()) != null) session.close();
    }

    @Override
    public void close() {
        running = false;
        executor.shutdownNow();
        closeIdleSessions();
    }
}
