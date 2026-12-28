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

import org.jemule.Main;
import org.jemule.config.ConfigApplyResult;
import org.jemule.config.ConfigFile;
import org.jemule.config.ConfigParameter;
import org.jemule.config.ServerConfig;
import org.jemule.core.*;
import org.jemule.core.ServerThreads.Tier;
import org.jemule.network.natt.NatCallbackService;
import org.jemule.network.natt.NatOpcodes;
import org.jemule.network.natt.UdpEndpoint;
import org.jemule.protocol.Tag;
import org.jemule.core.event.ClientEvent;
import org.jemule.core.event.EventManager;
import org.jemule.core.event.FileEvent;
import org.jemule.core.event.EventStatistics;
import org.jemule.kad.GlobalSearchForwarder;
import org.jemule.kad.KadNode;
import org.jemule.kad.KadSearchBridge;
import org.jemule.security.AdminAccessFilter;
import org.jemule.security.ChildAbuseFilter;
import org.jemule.security.FakeFileDetector;
import org.jemule.security.FloodProtector;
import org.jemule.security.IPFilter;
import org.jemule.security.IPFilterUpdater;
import org.jemule.security.ServerBans;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Main server class that coordinates networking, security, and data management.
 * Uses Java 21 Virtual Threads to handle massive concurrency.
 */
public class Server {
    private static final Logger log = LoggerFactory.getLogger(Server.class);
    private volatile ServerConfig config;
    private final org.jemule.core.HeapGuard heapGuard;
    private volatile ConfigFile configFile;
    private final ServerGossip serverGossip;
    private final ServerSearchBridge serverSearchBridge;
    /** Source searches on the verified eD2K servers, beside Kad, for the clients' OP_GETSOURCES. */
    private final ServerSourceSearcher serverSourceSearcher;
    /** Index update from the eD2K index peers (off unless serverIndexUpdateEnabled). */
    private final ServerIndexUpdater serverIndexUpdater;
    private final ServerRelay serverRelay;
    private final RelayFeed relayFeed;
    private final RelayFeedReceiver relayFeedReceiver;
    private final RelayIndexView relayIndexView;
    private final ClientRegistry registry = new ClientRegistry();
    private final java.util.Set<Socket> clientSockets = java.util.concurrent.ConcurrentHashMap.newKeySet();
    private final FileIndex fileIndex;
    private final org.jemule.core.MetricsHistory metricsHistory;
    /** The curves of the Status view: the last day, a sample a minute, in memory. */
    private final org.jemule.core.StatusHistory statusHistory = new org.jemule.core.StatusHistory();
    private volatile KadSourceService kadSourceService;
    /** Timers of the LowID hole punch: short (3 s at most), so kept apart from the maintenance tasks. */
    private final java.util.concurrent.ScheduledExecutorService natTimers = ServerThreads.maintenanceScheduler("nat-traversal");
    /**
     * Lugdunum NAT callback between LowID clients (natCallback, hot): keepalives, with their session tokens
     * (natCallbackToken, hot), requests and notices; and ed2k-server's LowID hole punch (natHolePunch, hot).
     */
    private final NatCallbackService natCallbackService = new NatCallbackService(
            () -> config.natTraversal().natCallback(), () -> config.natTraversal().natCallbackToken(),
            () -> config.natTraversal().holePunch(), () -> config.natTraversal().natCallbackCrossServer(),
            this::isIpBlocked, System::currentTimeMillis, new NatCallbackTransport(),
            new org.jemule.network.natt.KeepaliveToken(), registry::get, this::scheduleNatTimer);
    /** OFFERFILES v1 ceiling shared by all v1 connections, and its counters. */
    private final org.jemule.core.OfferFilesV1 offerFilesV1 = new org.jemule.core.OfferFilesV1();
    private final FloodProtector floodProtector;
    private final IPFilter ipFilter;
    /** eD2K servers banned by the administrator (banned_servers). */
    private final ServerBans serverBans = new ServerBans();
    private final IPFilterUpdater ipFilterUpdater;
    /** Countries of the addresses shown by the web panel; null when geoIpUrl is empty. */
    private final org.jemule.core.GeoIpUpdater geoIp;
    private final java.util.concurrent.atomic.AtomicBoolean geoIpStarted = new java.util.concurrent.atomic.AtomicBoolean();
    private final FakeFileDetector fakeFileDetector;
    private final ExecutorService executor;
    private final DatabaseManager db;
    /** Name cleaning rules, applied by the file index to every file coming in and to the results sent. */
    private final org.jemule.core.NameCleaner nameCleaner;
    /** Applies the name cleaning rules to the files indexed before them, on demand of the administrator. */
    private final org.jemule.core.NameCleaningJob nameCleaningJob;
    /** Purges the files not seen for fileRetentionDays, once a day (maintenance tier). */
    private final org.jemule.core.FilePurgeJob filePurgeJob;
    private final byte[] serverHash = new byte[16];

    // Map of UDP sockets bound by startUdpResponder so other components can send via the same source port
    private static final java.util.concurrent.ConcurrentHashMap<Integer, java.net.DatagramSocket> boundUdpSockets = new java.util.concurrent.ConcurrentHashMap<>();

    /** The UDP ports this server listens on over IPv6 at the moment; boundUdpSockets is shared by all the instances. */
    final java.util.Set<Integer> ipv6UdpPorts = java.util.concurrent.ConcurrentHashMap.newKeySet();

    /**
     * Send a UDP packet using a previously-bound DatagramSocket for the given local port.
     * Returns true if the packet was sent, false if no bound socket was available or send failed.
     */
    public static boolean sendUdpFromBoundPort(int localPort, byte[] data, InetAddress destAddr, int destPort) {
        java.net.DatagramSocket ds = boundUdpSockets.get(localPort);
        if (ds == null) {
            log.debug("No bound UDP socket for local port {}", localPort);
            return false;
        }
        try {
            ds.send(new java.net.DatagramPacket(data, data.length, destAddr, destPort));
            return true;
        } catch (IOException e) {
            log.debug("Failed to send UDP from bound port {} to {}:{} - {}", localPort, destAddr, destPort, e.getMessage());
            return false;
        }
    }

    private final EventManager eventManager;
    private final EventStatistics eventStatistics = new EventStatistics();
    private final ClientFactory clientFactory;
    private final AdminInterface admin;
    private volatile AdminWebPanel adminWebPanel;
    private volatile AdminAccessFilter adminAccessFilter;
    private volatile int boundAdminWebPort;
    private volatile boolean stopAdminWeb;
    private volatile ServerSocket adminSocket;
    private final java.util.Set<ClientHandler> connections = java.util.concurrent.ConcurrentHashMap.newKeySet();
    private final Map<String, String> pendingRestart = new java.util.concurrent.ConcurrentHashMap<>();
    private final ChildAbuseFilter abuseFilter;
    private final InetAddress publicIp;
    private final KadNode kadNode;
    private volatile KadSearchBridge kadSearchBridge;
    private final GlobalSearchForwarder globalSearchForwarder;
    /** Indexing and database writes, below the clients and the searches (ingestion tier). */
    private final IngestionExecutor ingestion = IngestionExecutor.create();
    /** Evaluation of the local index searches, off the client virtual threads (search tier). */
    private final org.jemule.core.SearchExecutor searchExecutor = org.jemule.core.SearchExecutor.create();
    /** Regular operations of the maintenance tier (server gossip polling). */
    private final java.util.concurrent.ScheduledExecutorService maintenance = ServerThreads.maintenanceScheduler("maintenance");
    private volatile boolean running = true;
    /** Set by the first {@link #stop()}: the console 'stop' and the JVM shutdown hook both call it. */
    private final AtomicBoolean stopping = new AtomicBoolean();
    /** Released once the first {@link #stop()} has closed everything. */
    private final CountDownLatch halted = new CountDownLatch(1);

    public byte[] getServerHash() {
        return serverHash;
    }

    public KadSearchBridge getKadSearchBridge() {
        return kadSearchBridge;
    }

    /** Search threads evaluating the local index searches of the clients. */
    public org.jemule.core.SearchExecutor getSearchExecutor() {
        return searchExecutor;
    }

    /** Whether the IP filter refuses {@code address}. */
    private boolean isIpBlocked(InetAddress address) {
        return ipFilter.isBlocked(address);
    }

    /** Lugdunum NAT callback between the LowID clients of this server. */
    public NatCallbackService getNatCallbackService() {
        return natCallbackService;
    }

    /**
     * UDP capabilities announced in ST_UDPFLAGS, OP_GLOBSERVSTATRES and OP_SERVER_DESC_RES: SRV_UDPFLG_* of eMule
     * server.h, and SRV_UDPFLG_FOREIGN_NAT_CALLBACK while the cross-server NAT callback is taken.
     */
    public int udpFlags() {
        return natCallbackService.udpFlags();
    }

    /**
     * The IPv6 extension of the LowID hole punch this server offers at the moment (#157): the mask of ST_NATT_IPV6
     * ({@code Tag.NATT_IPV6_*}), 0 when it is not offered.
     */
    public int nattIpv6Features() {
        return nattIpv6Features(config.natTraversal(), config.port(), ipv6UdpPorts);
    }

    /**
     * Bit 0x01 needs every part a client uses to be of any use: the callback's 0x9F, its token (only a proof counts
     * over IPv6), the hole punch, an address to send to, and TCP + 4 listening on it. Bit 0x02 also needs the two
     * obfuscated ports, and bit 0x04 (#158) the cross-server callback with them, as its request is always obfuscated.
     */
    static int nattIpv6Features(org.jemule.config.NatTraversalConfig nat, int port, java.util.Set<Integer> ipv6UdpPorts) {
        if (!nat.holePunch() || !nat.natCallbackToken() || nat.publicIpv6Address() == null
                || !ipv6UdpPorts.contains(port + 4)) {
            return 0;
        }
        int features = Tag.NATT_IPV6_KEEPALIVE;
        if (ipv6UdpPorts.contains(port + 12) && ipv6UdpPorts.contains(port + 14)) {
            features |= Tag.NATT_IPV6_OBFUSCATED;
            if (nat.crossServerEnabled()) features |= Tag.NATT_IPV6_FOREIGN;
        }
        return features;
    }

    /**
     * ST_IPV6 (this server's address) and ST_NATT_IPV6 ({@link #nattIpv6Features()}), always together; none when the
     * extension is not offered.
     */
    public List<Tag> nattIpv6Tags() {
        return nattIpv6Tags(Tag.NATT_IPV6_KEEPALIVE);
    }

    /** The same, only while the feature {@code required} is offered. */
    private List<Tag> nattIpv6Tags(int required) {
        org.jemule.config.NatTraversalConfig nat = config.natTraversal(); // read once: it may be replaced meanwhile
        int features = nattIpv6Features(nat, config.port(), ipv6UdpPorts);
        if ((features & required) == 0) return List.of();
        return List.of(new Tag(Tag.TYPE_HASH, Tag.NAME_IPV6, nat.publicIpv6Address()),
                new Tag(Tag.TYPE_INT8, Tag.NAME_NATT_IPV6, (byte) features));
    }

    /** Runs a timer of the LowID hole punch; none once the server stops. */
    private void scheduleNatTimer(Runnable task, long delayMs) {
        try {
            natTimers.schedule(() -> {
                try {
                    task.run();
                } catch (RuntimeException e) {
                    log.warn("NAT traversal timer failed", e);
                }
            }, delayMs, TimeUnit.MILLISECONDS);
        } catch (java.util.concurrent.RejectedExecutionException e) {
            log.debug("NAT traversal timer dropped: the server is stopping");
        }
    }

    /** Notices of the NAT callback: TCP on the target's server connection, UDP obfuscated with its server key. */
    private final class NatCallbackTransport implements NatCallbackService.Transport {
        @Override
        public void sendTcp(long clientId, Packet packet) {
            registry.sendTo(clientId, packet);
        }

        @Override
        public void sendTcp(ClientState client, Packet packet) {
            registry.sendToConnection(client.connectionId(), packet);
        }

        @Override
        public void sendUdp(java.net.DatagramSocket socket, UdpEndpoint to, byte[] datagram) {
            int key = org.jemule.security.UdpObfuscation.serverKeyFor(to.address());
            UdpReply reply = new UdpReply(socket, to.address(), to.port(),
                    plain -> org.jemule.security.UdpObfuscation.encryptForClient(plain, key));
            try {
                Server.this.sendUdp(reply, datagram, "NAT callback");
            } catch (IOException e) {
                log.debug("NAT callback notice to {}:{} failed: {}", to.address().getHostAddress(), to.port(),
                        e.getMessage());
            }
        }
    }

    /** Kad source searches for the clients' OP_GETSOURCES; finds nothing while no Kad node runs. */
    public KadSourceService getKadSourceService() {
        KadSourceService service = kadSourceService;
        if (service == null) {
            synchronized (this) {
                if (kadSourceService == null) {
                    // Kad and the verified eD2K servers are asked at once; Kad's sources come first (they carry
                    // the user hash and crypt options)
                    kadSourceService = new KadSourceService((hash, size) -> {
                        KadSearchBridge bridge = kadSearchBridge;
                        java.util.concurrent.CompletableFuture<java.util.List<org.jemule.kad.KadPacket.KadSource>> kad =
                                bridge == null ? java.util.concurrent.CompletableFuture.completedFuture(java.util.List.of())
                                        : bridge.searchSources(hash, size);
                        return kad.thenCombine(serverSourceSearcher.search(hash, size), (fromKad, fromServers) -> {
                            java.util.List<org.jemule.kad.KadPacket.KadSource> all = new java.util.ArrayList<>(fromKad);
                            all.addAll(fromServers);
                            return all;
                        });
                    }, registry, ipFilter::isBlocked, this::configSnapshot, System::currentTimeMillis, () -> {
                        KadSearchBridge bridge = kadSearchBridge;
                        return bridge == null ? 0 : bridge.getSourceRequestsRefused();
                    });
                }
                service = kadSourceService;
            }
        }
        return service;
    }

    public void setKadSearchBridge(KadSearchBridge kadSearchBridge) {
        this.kadSearchBridge = kadSearchBridge;
    }

    /** Time the results of a Kad or eD2K server search are reused (remoteSearchCacheMinutes, hot). */
    private long remoteSearchCacheTtlMs() {
        return org.jemule.core.RemoteSearchCache.ttlMs(config.remoteSearchCacheMinutes());
    }

    private static final long MB = 1024 * 1024;
    /**
     * Live heap per indexed file, everything included (Kad, clients, H2 cache): 365 MB of old generation for 1,521,140
     * files in production with 1.2.24, the index taking about 230 bytes of it; the Lucene index keeps about 46 bytes
     * per file in the heap (110 MB for 2,398,695 files).
     */
    static final long HEAP_BYTES_PER_FILE = 80;

    /**
     * Warns when the old generation is too small for the indexed files: the heap guard then refuses new files soon,
     * or already. The JVM only takes a quarter of the RAM by default, a third of it for the young generation: on a
     * 1 GB server, about 160 MB of old generation.
     *
     * @param oldGenBytes size the old generation may grow to, 0 when unknown (the whole heap is counted then)
     * @return the warning, or null if the heap is large enough
     */
    static String heapWarning(long maxHeapBytes, long oldGenBytes, long files) {
        long old = oldGenBytes > 0 ? oldGenBytes : maxHeapBytes;
        long needed = (long) (files * HEAP_BYTES_PER_FILE / org.jemule.core.HeapGuard.MAX_LIVE_RATIO);
        if (old >= needed) return null;
        long capacity = (long) (old * org.jemule.core.HeapGuard.MAX_LIVE_RATIO / HEAP_BYTES_PER_FILE);
        long recommended = maxHeapBytes - old + needed;
        return String.format("Heap: %d MB at most (%d MB of old generation) for %d indexed files: new files are refused "
                + "beyond about %d files (heap guard). About %d MB of heap recommended: start the JVM with -Xmx (or "
                + "-XX:MaxRAMPercentage=75)", maxHeapBytes / MB, old / MB, files, capacity, recommended / MB);
    }

    /**
     * Background Kad searches of the UDP global searches received from clients of other servers.
     */
    public GlobalSearchForwarder getGlobalSearchForwarder() {
        return globalSearchForwarder;
    }

    /**
     * Active bridge for keyword searches against verified server peers.
     */
    public ServerSearchBridge getServerSearchBridge() {
        return serverSearchBridge;
    }

    /**
     * Adds server endpoints explicitly reported by a connected client for normal gossip verification.
     */
    public int onClientReportedServerList(byte[] data) {
        return serverGossip.addClientReportedServerList(data);
    }

    public byte[] getClientServerList() {
        return serverGossip.clientServerList(publicIp, config.port());
    }

    /**
     * The embedded Kademlia node, or null when {@code kadEnabled=false}.
     */
    public KadNode getKadNode() {
        return kadNode;
    }

    /**
     * Called once a client has logged in: HighID clients bootstrap the Kad routing table.
     */
    public void onClientLoggedIn(ClientState client) {
        KadNode node = kadNode;
        if (node != null) {
            node.onClientConnected(client);
        }
    }

    /**
     * Initializes the server with configuration and core components.
     *
     * @param config        The server configuration.
     * @param clientFactory The factory for creating client states.
     */
    public Server(ServerConfig config, ClientFactory clientFactory) {
        this.config = config;
        this.clientFactory = clientFactory;
        this.eventManager = new EventManager();
        setupDefaultListeners();
        this.floodProtector = new FloodProtector(config.floodMaxRequestsPerSecond());
        this.ipFilter = new IPFilter();
        this.ipFilterUpdater = createIpFilterUpdater(config.ipFilterPath());
        this.geoIp = config.geoIpUrl().isEmpty() ? null
                : new org.jemule.core.GeoIpUpdater(config.geoIpUrl(), geoIpCachePath(config));
        if (!config.natTraversal().publicIpv6().isEmpty() && config.natTraversal().publicIpv6Address() == null) {
            log.warn("publicIpv6 ignored, not a global unicast IPv6 address: {}", config.natTraversal().publicIpv6());
        }
        this.serverGossip = new ServerGossip(config.serverPeers(), this.ipFilter, serverBans);
        this.serverGossip.useSockets(() -> boundUdpSockets.get(config.port() + 4),
                () -> boundUdpSockets.get(config.port() + 14), this::buildGlobServStatRes);
        this.fakeFileDetector = new FakeFileDetector();
        this.fakeFileDetector.setEnabled(config.fakeFileDetectionEnabled());
        // TCP and UDP access of the clients; admin, searches, ingestion and maintenance have their own threads
        this.executor = ServerThreads.clientExecutor();

        DatabaseManager dbMgr = null;
        try {
            dbMgr = new DatabaseManager(
                    config.database(),
                    config.databasePath(),
                    config.cbFailureRateThreshold(),
                    config.cbMinimumNumberOfCalls(),
                    config.cbWaitDurationInSeconds()
            );
            this.fakeFileDetector.setDatabaseManager(dbMgr);
            // Bans apply even when the fake file heuristics are disabled. The names the child abuse filter rejected
            // stay in the database: the filter rejects them anyway
            List<DatabaseManager.BannedName> banned = dbMgr.loadBannedNames(ChildAbuseFilter.BAN_REASON);
            banned.forEach(n -> this.fakeFileDetector.addBannedName(n.name()));
            log.info("Loaded {} banned file names from database ({} in all with the child abuse filter's)",
                    banned.size(), dbMgr.countBannedNames());
            this.serverBans.setDatabaseManager(dbMgr);
            dbMgr.loadBannedServers().forEach(this.serverBans::addLoaded);
            if (serverBans.size() > 0) log.info("Loaded {} banned eD2K servers from database", serverBans.size());
        } catch (SQLException e) {
            log.error("Failed to initialize the database ({}): {}. The files are not saved until the next start",
                    config.database(), e.getMessage());
        }

        this.db = dbMgr;
        this.abuseFilter = ChildAbuseFilter.load(config.childAbuseKeywordsPath());
        java.nio.file.Path indexPath = fileIndexPath(config);
        this.fileIndex = new FileIndex(db, eventManager, abuseFilter, indexPath);
        this.fileIndex.setPersistenceExecutor(ingestion);
        // Most time a write of the file index takes to reach the searches (indexRefreshSeconds, hot)
        this.fileIndex.refreshEvery(config.indexRefreshSeconds() * 1000L);
        this.nameCleaner = org.jemule.core.NameCleaner.load(db);
        this.fileIndex.setNameCleaner(nameCleaner);
        this.nameCleaningJob = new org.jemule.core.NameCleaningJob(db, fileIndex, nameCleaner);
        // Every channel (clients, Kad, other servers) stops bringing new files at maxFiles, or when the heap or the
        // disk of the index is full
        this.heapGuard = org.jemule.core.HeapGuard.jvm();
        org.jemule.core.DiskGuard diskGuard = org.jemule.core.DiskGuard.of(indexPath);
        // this.config: the field, which a settings change replaces, not the constructor parameter
        this.fileIndex.setCapacity(() -> this.config.maxFiles(), () -> heapGuard.full() || diskGuard.full());
        this.metricsHistory = new org.jemule.core.MetricsHistory(db);
        registerStatusMetrics();
        // this.config: the field, which a settings change replaces (fileRetentionDays, sourceCountMaxAgeDays and
        // bannedHashPrefixes are hot)
        this.filePurgeJob = new org.jemule.core.FilePurgeJob(db, fileIndex, () -> this.config.fileRetentionDays(),
                () -> this.config.sourceCountMaxAgeDays());
        this.fileIndex.setBannedHashPrefixes(() -> this.config.bannedHashPrefixes());
        String heapWarning = heapWarning(Runtime.getRuntime().maxMemory(), heapGuard.maxBytes(), fileIndex.fileCount());
        if (heapWarning != null) {
            log.warn(heapWarning);
        } else {
            log.info("Heap: {} MB at most for {} indexed files", Runtime.getRuntime().maxMemory() / MB, fileIndex.fileCount());
        }
        this.globalSearchForwarder = new GlobalSearchForwarder(() -> kadSearchBridge, abuseFilter,
                config.kad().enabled() && config.kad().forkSearchEnabled() && config.kad().forkGlobalSearches());
        // Relay mode: the relay server is asked over its TCP sessions, never also as a peer
        this.serverSourceSearcher = new ServerSourceSearcher(this::peersButRelay,
                () -> boundUdpSockets.get(config.port() + 4));
        this.serverSearchBridge = new ServerSearchBridge(this::peersButRelay,
                () -> boundUdpSockets.get(config.port() + 4), fileIndex, fakeFileDetector);
        this.serverSearchBridge.setIngestionExecutor(ingestion);
        this.serverSearchBridge.setResultCacheTtl(this::remoteSearchCacheTtlMs);
        this.serverIndexUpdater = new ServerIndexUpdater(this::peersButRelay, fileIndex, fakeFileDetector,
                () -> this.config.serverIndexUpdate(), this::nearlyFull);
        this.serverIndexUpdater.setIngestionExecutor(ingestion);
        // Relay mode: the searches and source requests are played on the relay server, and the files found sent there
        this.serverRelay = new ServerRelay(() -> this.config.relayServer(), fileIndex, fakeFileDetector);
        this.serverRelay.setBanned(serverBans::isBanned);
        // The bans loaded from the database win over serverPeers and relayServer
        for (ServerBans.Ban ban : serverBans.list()) {
            InetAddress address = ServerBans.parse(ban.ip());
            serverGossip.forget(address);
            warnIfConfigured(address, config);
        }
        this.relayFeed = new RelayFeed(() -> serverRelay.endpoint() != null, this::relayFeedTarget,
                () -> this.config.relayFeed().effectiveToken());
        this.fileIndex.setRelayFeed(relayFeed);
        // The relay server's file count and history, shown here instead of the fallback index's
        this.relayIndexView = new RelayIndexView(() -> RelayFeed.uri(this.config.relayServer(),
                this.config.relayFeed().port(), this.config.relayFeed().effectiveToken(), RelayIndexView.PATH),
                () -> this.config.relayFeed().effectiveToken());
        // Receiving side: the files of the relay servers allowed by relayClients
        // with this server's thresholds for the channel that found each file on the relay (#84)
        this.relayFeedReceiver = new RelayFeedReceiver(() -> this.config.relayFeed(),
                origin -> RelayFeedReceiver.minSources(this.config, origin), fileIndex, fakeFileDetector, ingestion);
        if (!config.relayServer().isBlank()) {
            log.info("Relay mode: the index of {} is used and fed ({}); the local index is only a fallback",
                    config.relayServer(), relayFeedTarget() == null
                            ? "NO FEED: relayFeedPort or relayToken missing, the files found are lost" : relayFeedTarget());
        }
        this.kadNode = config.kad().enabled()
                ? new KadNode(config.kad(), config.port(), db, fileIndex, abuseFilter, fakeFileDetector,
                        kadNodesCachePath(config))
                : null;
        if (kadNode != null) kadNode.setIngestionExecutor(ingestion);
        this.adminAccessFilter = new AdminAccessFilter(config.adminAllowedIps(), config.adminAllowedMacs());
        this.admin = new AdminInterface(this, registry, fileIndex, ipFilter, fakeFileDetector);
        this.adminWebPanel = new AdminWebPanel(this);
        this.publicIp = resolvePublicIp(config.publicIp());

        // Generate a stable server hash based on public IP and port
        byte[] ipPort = (publicIp.getHostAddress() + ":" + config.port()).getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] md5;
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("MD5");
            md5 = digest.digest(ipPort);
        } catch (java.security.NoSuchAlgorithmException e) {
            md5 = new byte[16];
        }
        System.arraycopy(md5, 0, serverHash, 0, 16);
    }

    /**
     * Directory of the file index, next to the H2 database ({@code databasePath}.index, with MySQL too); null for a
     * database in memory, whose index stays in the heap.
     */
    static java.nio.file.Path fileIndexPath(ServerConfig config) {
        String path = config.databasePath();
        if (path == null || path.isBlank() || path.trim().startsWith("mem:")) return null;
        return java.nio.file.Path.of(path.trim() + ".index");
    }

    /** Cache of the downloaded Kad nodes.dat list, kept next to the H2 database when its path is a real file. */
    private static java.nio.file.Path kadNodesCachePath(ServerConfig config) {
        String path = config.databasePath();
        if (path == null || path.isBlank() || path.trim().startsWith("mem:")) return null;
        try {
            return java.nio.file.Path.of(path + ".nodes.dat");
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Cache of the country database, next to the H2 database when its path is a real file. */
    private static java.nio.file.Path geoIpCachePath(ServerConfig config) {
        String path = config.databasePath();
        if (path == null || path.isBlank() || path.trim().startsWith("mem:")) return null;
        try {
            return java.nio.file.Path.of(path.trim() + ".geoip.csv.gz");
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** The ISO country code of an address for the web panel, or null when unknown or not configured. */
    public String country(java.net.InetAddress address) {
        return geoIp == null ? null : geoIp.country(address);
    }

    private IPFilterUpdater createIpFilterUpdater(String filterPath) {
        if (filterPath == null || filterPath.isBlank()) return null;
        try {
            // Started once the local filter is loaded (startIpFilterLoading): an update is checked against it
            return new IPFilterUpdater(ipFilter, Path.of(filterPath), IPFilterUpdater.bundledSources());
        } catch (IOException | IllegalArgumentException e) {
            log.error("Could not start IP filter updates for {}: {}", filterPath, e.getMessage());
            return null;
        }
    }

    /**
     * The IPv4 address announced to the clients (OP_SERVERIDENT, server lists): ed2k carries only 4-byte addresses,
     * so an IPv6 address is never returned.
     */
    static InetAddress resolvePublicIp(String configIp) {
        if (configIp != null && !configIp.isBlank()) {
            try {
                InetAddress configured = InetAddress.getByName(configIp);
                if (configured instanceof java.net.Inet4Address) return configured;
                log.warn("publicIp {} is not an IPv4 address (ed2k announces IPv4 only), falling back to auto-detect", configIp);
            } catch (Exception e) {
                log.warn("Invalid publicIp in config ({}), falling back to auto-detect", configIp);
            }
        }
        try {
            var interfaces = NetworkInterface.getNetworkInterfaces();
            if (interfaces != null) {
                for (var iface : Collections.list(interfaces)) {
                    if (iface.isLoopback() || !iface.isUp()) continue;
                    var addrs = iface.getInetAddresses();
                    while (addrs.hasMoreElements()) {
                        InetAddress a = addrs.nextElement();
                        if (a instanceof java.net.Inet4Address && !a.isLoopbackAddress() && !a.isLinkLocalAddress()) {
                            log.info("Auto-detected public IPv4: {} (interface: {})", a.getHostAddress(), iface.getName());
                            return a;
                        }
                    }
                }
            }
        } catch (Exception e) {
            log.warn("Failed to auto-detect public IP: {}", e.getMessage());
        }
        try {
            InetAddress local = InetAddress.getLocalHost();
            if (local instanceof java.net.Inet4Address && !local.isLoopbackAddress()) {
                log.info("Using InetAddress.getLocalHost(): {}", local.getHostAddress());
                return local;
            }
        } catch (Exception ignored) {
        }
        log.warn("Could not resolve public IP, using 127.0.0.1 as fallback");
        try {
            return InetAddress.getByAddress(new byte[]{127, 0, 0, 1});
        } catch (java.net.UnknownHostException e) {
            throw new IllegalStateException(e); // never thrown for a 4-byte address
        }
    }

    public InetAddress getPublicIp() {
        return publicIp;
    }

    public EventStatistics getEventStatistics() {
        return eventStatistics;
    }

    ClientRegistry getClientRegistry() {
        return registry;
    }

    IPFilter getIPFilter() {
        return ipFilter;
    }

    public AdminAccessFilter getAdminAccessFilter() {
        return adminAccessFilter;
    }

    FakeFileDetector getFakeFileDetector() {
        return fakeFileDetector;
    }

    DatabaseManager getDatabaseManager() {
        return db;
    }

    org.jemule.core.NameCleaner getNameCleaner() {
        return nameCleaner;
    }

    org.jemule.core.NameCleaningJob getNameCleaningJob() {
        return nameCleaningJob;
    }

    /** The purge of the files not seen for fileRetentionDays. */
    org.jemule.core.FilePurgeJob getFilePurgeJob() {
        return filePurgeJob;
    }

    ServerConfig getConfig() {
        return config;
    }

    /** The configuration currently in effect, for the admin interfaces of other packages. */
    /** The index update from the eD2K index peers. */
    public ServerIndexUpdater getServerIndexUpdater() {
        return serverIndexUpdater;
    }

    public ServerRelay getServerRelay() {
        return serverRelay;
    }

    RelayFeed getRelayFeed() {
        return relayFeed;
    }

    RelayFeedReceiver getRelayFeedReceiver() {
        return relayFeedReceiver;
    }

    RelayIndexView getRelayIndexView() {
        return relayIndexView;
    }

    private volatile ServerConfig relayFeedTargetOf;
    private volatile java.net.URI relayFeedTarget;

    /** Where the relay mode posts the files found: null without a relay server, a feed port or a token. */
    private java.net.URI relayFeedTarget() {
        ServerConfig current = config;
        if (current != relayFeedTargetOf) {
            relayFeedTarget = RelayFeed.target(current.relayServer(), current.relayFeed().port(),
                    current.relayFeed().effectiveToken());
            relayFeedTargetOf = current;
        }
        return relayFeedTarget;
    }

    /**
     * Files announced to the clients (OP_SERVERSTATUS) and to the other servers (OP_GLOBSERVSTATRES): in relay mode,
     * those of the relay server's index, whose files the searches return, as its last status gave them.
     */
    public int announcedFileCount() {
        int local = fileIndex.fileCount();
        ServerRelay relay = serverRelay;
        if (relay == null || relay.endpoint() == null) return local;
        Long relayFiles = serverGossip.serverViews().stream()
                .filter(view -> view.files() != null && relay.isRelayServer(view.endpoint().address()))
                .map(ServerGossip.ServerView::files)
                .max(Long::compare).orElse(null);
        // Before its first status (at the start), what its admin panel told
        if (relayFiles == null) relayFiles = relayIndexView.files();
        return announcedFiles(local, relayFiles);
    }

    /** The relay server's file count when known, the local one otherwise. */
    static int announcedFiles(int local, Long relayFiles) {
        if (relayFiles == null || relayFiles < 0) return local;
        return (int) Math.min(Integer.MAX_VALUE, relayFiles);
    }

    /** The verified peers, but the relay server in relay mode: that one is asked over its TCP sessions. */
    private java.util.Collection<ServerGossip.VerifiedPeer> peersButRelay() {
        java.util.Collection<ServerGossip.VerifiedPeer> peers = serverGossip.verifiedPeers();
        ServerRelay relay = serverRelay;
        if (relay == null || relay.endpoint() == null) return peers;
        return peers.stream().filter(peer -> !relay.isRelayServer(peer.endpoint().address())).toList();
    }

    /**
     * Whether an address is another eD2K server: a configured or verified peer, or the relay server. What such a
     * server asks (its relay and index update sessions, its UDP global searches) gets the local answer only: it
     * searches Kad and the other servers itself, and a search sent on from here would come back to it, or loop
     * between servers through the index updates.
     */
    public boolean isPeerServer(InetAddress address) {
        return serverGossip.isServer(address) || serverRelay.isRelayServer(address);
    }

    /** Whether {@code address} is one of the relay servers of {@code relayClients}, as configured now. */
    public boolean isRelayClient(InetAddress address) {
        return relayFeedReceiver.allowed(address);
    }

    /** The eD2K servers banned by the administrator. */
    public ServerBans getServerBans() {
        return serverBans;
    }

    /** Whether the administrator banned the eD2K server at {@code address}. */
    public boolean isServerBanned(InetAddress address) {
        return serverBans.isBanned(address);
    }

    /**
     * Bans an eD2K server, by address (all its ports), for good: it is forgotten at once by the server gossip (no
     * longer verified, listed, searched, asked for sources or updated from), its UDP server traffic is dropped from
     * now on, and its client sessions are closed and refused. A configured peer or relay server may be banned too:
     * the ban wins, with a warning.
     *
     * @param reason the administrator's reason, null or blank for none
     */
    public ServerBans.Ban banServer(java.net.Inet4Address address, String reason) {
        ServerBans.Ban ban = serverBans.ban(address, reason, System.currentTimeMillis());
        int forgotten = serverGossip.forget(address);
        warnIfConfigured(address, config);
        if (serverRelay.isConfiguredRelayServer(address)) serverRelay.closeIdleSessions();
        int kicked = kickIp(address.getHostAddress());
        if (running) serverIndexUpdater.refreshWorkers();
        log.info("eD2K server {} banned{}: {} known server(s) at that address forgotten, {} client session(s) closed",
                ban.ip(), ban.reason().isEmpty() ? "" : " (" + ban.reason() + ")", forgotten, kicked);
        return ban;
    }

    /**
     * Lifts the ban of an eD2K server: it may be discovered and verified again (a configured peer only after a
     * restart, a relay server at once).
     *
     * @return false when it was not banned
     */
    public boolean unbanServer(java.net.Inet4Address address) {
        boolean wasBanned = serverBans.unban(address);
        if (wasBanned) log.info("eD2K server {} no longer banned", address.getHostAddress());
        return wasBanned;
    }

    /** Warns when a banned server is a configured peer (serverPeers) or the relay server (relayServer). */
    private void warnIfConfigured(InetAddress address, ServerConfig current) {
        if (address == null) return;
        try {
            if (ServerGossip.parseEndpoints(current.serverPeers()).stream().anyMatch(e -> e.address().equals(address))) {
                log.warn("Banned eD2K server {} is a configured server peer (serverPeers): the ban wins, it is not used",
                        address.getHostAddress());
            }
        } catch (IllegalArgumentException e) {
            // An invalid serverPeers is reported where it is read
        }
        if (serverRelay.isConfiguredRelayServer(address)) {
            log.warn("Banned eD2K server {} is the relay server (relayServer): the ban wins, relay mode is off while "
                    + "it is banned", address.getHostAddress());
        }
    }

    /** True when a server announces at least 90% of its maximum users. */
    private boolean nearlyFull(ServerGossip.Endpoint endpoint) {
        return serverGossip.serverViews().stream()
                .filter(v -> v.endpoint().equals(endpoint))
                .anyMatch(v -> v.users() != null && v.maxUsers() != null && v.maxUsers() > 0
                        && v.users() >= v.maxUsers() * 0.9);
    }

    /** Counters of the source searches on the other eD2K servers. */
    public java.util.Map<String, Object> serverSourceStats() {
        return serverSourceSearcher.stats();
    }

    /** Tells when the heap cannot take more indexed files. */
    public org.jemule.core.HeapGuard getHeapGuard() {
        return heapGuard;
    }

    public ServerConfig configSnapshot() {
        return config;
    }

    /** The file the configuration was loaded from and is written back to, or null when the server has none. */
    public ConfigFile getConfigFile() {
        return configFile;
    }

    /** Sets the configuration file used by {@code reloadConfig()} and by the admin edits. */
    public void setConfigFile(ConfigFile configFile) {
        this.configFile = configFile;
    }

    AdminWebPanel getAdminWebPanel() {
        return adminWebPanel;
    }

    List<ServerGossip.VerifiedPeer> getVerifiedServerPeers() {
        return List.copyOf(serverGossip.verifiedPeers());
    }

    List<ServerGossip.ServerView> getServerViews() {
        return serverGossip.serverViews();
    }

    int getAdminWebPort() {
        AdminWebPanel panel = adminWebPanel;
        return panel == null ? 0 : panel.port();
    }

    /** The port the web admin panel is currently listening on (0 when it is disabled). */
    public int adminWebPort() {
        return getAdminWebPort();
    }

    /**
     * Applies new configuration values while the server keeps running and writes them to the configuration file.
     * Values whose scope is {@link ConfigParameter.Scope#RESTART} are written but the running server keeps its current
     * value until the next start; they are listed by {@link #pendingRestart()}. An invalid value is reported as an
     * error and leaves both the configuration and the file unchanged.
     *
     * @param values raw values indexed by their {@code server.properties} key
     */
    public synchronized ConfigApplyResult updateConfig(Map<String, String> values) {
        ConfigApplyResult.Builder result = ConfigApplyResult.builder();
        Map<String, String> normalized = new java.util.LinkedHashMap<>();
        for (Map.Entry<String, String> entry : values.entrySet()) {
            ConfigParameter parameter = ConfigParameter.byKey(entry.getKey());
            if (parameter == null) {
                result.error("Unknown configuration key: " + entry.getKey());
                continue;
            }
            try {
                parameter.validate(entry.getValue());
                normalized.put(parameter.key(), parameter.normalize(entry.getValue()));
            } catch (IllegalArgumentException e) {
                result.error(e.getMessage());
            }
        }
        if (!result.build().success()) {
            return result.build();
        }

        Properties target = new Properties();
        config.toProperties().forEach(target::setProperty);
        normalized.forEach(target::setProperty);
        ServerConfig requested;
        try {
            requested = resolvePaths(ServerConfig.fromProperties(target));
        } catch (RuntimeException e) {
            return result.error("Invalid configuration: " + e.getMessage()).build();
        }

        ConfigFile file = configFile;
        if (file != null) {
            try {
                file.update(normalized);
            } catch (IOException e) {
                log.error("Could not write the configuration to {}: {}", file.path(), e.getMessage());
                return result.error("Could not write " + file.path() + ": " + e.getMessage()).build();
            }
        }
        apply(requested, normalized.keySet(), result);
        log.info("Configuration updated: {}", result.build().summary());
        return result.build();
    }

    /**
     * Applies the configuration file as it is now on disk, with the same scopes as {@link #updateConfig(Map)}. A
     * file holding an invalid value is rejected as a whole.
     */
    public synchronized ConfigApplyResult reloadConfig() {
        ConfigFile file = configFile;
        if (file == null) {
            return ConfigApplyResult.builder().error("No configuration file is associated with this server").build();
        }
        if (!file.exists()) {
            return ConfigApplyResult.builder().error("Configuration file not found: " + file.path()).build();
        }
        ConfigApplyResult.Builder result = ConfigApplyResult.builder();
        Properties loaded;
        try {
            loaded = file.load();
        } catch (IOException e) {
            return result.error("Could not reload " + file.path() + ": " + e.getMessage()).build();
        }
        for (ConfigParameter parameter : ConfigParameter.ordered()) {
            String value = loaded.getProperty(parameter.key());
            if (value == null) continue;
            try {
                parameter.validate(value);
            } catch (IllegalArgumentException e) {
                result.error(e.getMessage());
            }
        }
        if (!result.build().success()) {
            return result.build();
        }
        ServerConfig requested;
        try {
            requested = resolvePaths(ServerConfig.fromProperties(loaded));
        } catch (RuntimeException e) {
            return result.error("Could not reload " + file.path() + ": " + e.getMessage()).build();
        }
        apply(requested, requested.toProperties().keySet(), result);
        log.info("Configuration reloaded from {}: {}", file.path(),
                result.build().summary().isEmpty() ? "no change" : result.build().summary());
        return result.build();
    }

    /** Values written to the configuration file that the running server will only use after a restart. */
    public Map<String, String> pendingRestart() {
        return Map.copyOf(pendingRestart);
    }

    private ServerConfig resolvePaths(ServerConfig requested) {
        ConfigFile file = configFile;
        return file == null ? requested : file.resolve(requested);
    }

    /**
     * Makes the hot and admin parameters of {@code requested} the running configuration and records its other
     * changed values as pending until the next restart.
     */
    private void apply(ServerConfig requested, java.util.Set<String> keys, ConfigApplyResult.Builder result) {
        ServerConfig previous = config;
        Map<String, String> running = previous.toProperties();
        Map<String, String> wanted = requested.toProperties();
        Properties effective = new Properties();
        running.forEach(effective::setProperty);
        java.util.Set<String> changed = new java.util.LinkedHashSet<>();
        for (String key : keys) {
            ConfigParameter parameter = ConfigParameter.byKey(key);
            if (parameter == null) continue;
            String value = wanted.get(parameter.key());
            boolean same = parameter.sameValue(running.get(parameter.key()), value);
            if (parameter.scope() == ConfigParameter.Scope.RESTART) {
                if (same) {
                    pendingRestart.remove(parameter.key());
                } else {
                    pendingRestart.put(parameter.key(), value);
                    result.deferred(parameter.key());
                }
            } else if (!same) {
                effective.setProperty(parameter.key(), value);
                changed.add(parameter.key());
            }
        }
        if (changed.isEmpty()) return;
        ServerConfig updated = ServerConfig.fromProperties(effective);
        this.config = updated;

        if (changed.contains("floodMaxRequestsPerSecond")) {
            floodProtector.setMaxPerSec(updated.floodMaxRequestsPerSecond());
        }
        if (changed.contains("fakeFileDetectionEnabled")) {
            fakeFileDetector.setEnabled(updated.fakeFileDetectionEnabled());
        }
        if (changed.contains("ipFilterPath")) {
            reloadIpFilter(updated.ipFilterPath());
        }
        if (changed.contains("childAbuseKeywordsPath")) {
            reloadChildAbuseKeywords(updated.childAbuseKeywordsPath());
        }
        if (changed.contains("indexRefreshSeconds")) {
            fileIndex.refreshEvery(updated.indexRefreshSeconds() * 1000L);
        }
        if (changed.stream().anyMatch(key -> ConfigParameter.byKey(key).scope() == ConfigParameter.Scope.ADMIN)) {
            rebuildAdminAccess(previous, updated);
        }
        changed.forEach(result::applied);
    }

    /**
     * Rebuilds the admin access filter and restarts the web panel when its port or bind address changed. The panel is
     * always stopped when {@code adminWebPort} becomes 0.
     */
    private void rebuildAdminAccess(ServerConfig previous, ServerConfig updated) {
        this.adminAccessFilter = new AdminAccessFilter(updated.adminAllowedIps(), updated.adminAllowedMacs());
        boolean bindChanged = !java.util.Objects.equals(previous.adminBindAddress(), updated.adminBindAddress());
        if (previous.adminPort() != updated.adminPort() || bindChanged) {
            restartAdminConsole(updated.adminPort());
        }
        AdminWebPanel panel = adminWebPanel;
        boolean portChanged = previous.adminWebPort() != updated.adminWebPort();
        if (updated.adminWebPort() == 0) {
            if (panel != null) {
                adminWebPanel = null;
                boundAdminWebPort = 0;
                afterAdminResponse(() -> {
                    panel.close();
                    log.info("Web admin panel disabled");
                });
            }
            return;
        }
        if (panel == null) {
            adminWebPanel = new AdminWebPanel(this);
            boundAdminWebPort = 0;
            startWebPanel(adminWebPanel, updated.adminWebPort());
            return;
        }
        if (portChanged || bindChanged) {
            afterAdminResponse(() -> {
                panel.stop();
                startWebPanel(panel, updated.adminWebPort());
            });
        }
    }

    /**
     * Runs a web panel restart shortly after the current request: the change may come from the panel itself, whose
     * answer must be sent before its listener is stopped.
     */
    private static void afterAdminResponse(Runnable action) {
        ServerThreads.start(Tier.ADMIN, "AdminWebRestart", () -> {
            try {
                Thread.sleep(500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            action.run();
        });
    }

    /** Closes the TCP admin console and starts a new one when its port is not 0. */
    private void restartAdminConsole(int newPort) {
        ServerSocket socket = adminSocket;
        adminSocket = null;
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException e) {
                log.debug("Error closing the admin console: {}", e.getMessage());
            }
        }
        if (newPort > 0) {
            ServerThreads.start(Tier.ADMIN, "AdminPort", this::serveAdminPort);
        }
    }

    private void startWebPanel(AdminWebPanel panel, int port) {
        stopAdminWeb = false;
        // The countries are only shown by the web panel: read or downloaded once it runs
        if (geoIp != null && geoIpStarted.compareAndSet(false, true)) geoIp.start();
        ServerThreads.start(Tier.ADMIN, "AdminWebSupervisor", () -> {
            while (running && !stopAdminWeb) {
                try {
                    panel.start(port);
                    boundAdminWebPort = panel.port();
                    return;
                } catch (IOException e) {
                    log.error("Admin web panel port {} unavailable (retrying in 5s): {}", port, e.getMessage());
                    try {
                        Thread.sleep(5000);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
            }
        });
    }

    /** Reloads the IP filter from the given path; an empty path disables the filter and its updates. */
    public void reloadIpFilter(String path) {
        if (path == null || path.isBlank()) {
            ipFilter.clear();
            log.info("IP filter disabled (empty ipFilterPath)");
            return;
        }
        ServerThreads.start(Tier.MAINTENANCE, "IpFilterReload", () -> {
            try {
                ipFilter.loadFromFile(path);
            } catch (RuntimeException e) {
                log.error("Could not reload IP filter from {}: {}", path, e.getMessage());
            } catch (Exception e) {
                log.error("Could not reload IP filter from {}: {}", path, e.getMessage());
            }
        });
    }

    /** Disconnects one client by its numeric client ID, or by nickname when it does not match an ID. */
    public boolean kickClient(String identifier) {
        if (identifier == null || identifier.isBlank()) return false;
        String wanted = identifier.trim();
        long id = -1;
        try {
            id = Long.parseUnsignedLong(wanted);
        } catch (NumberFormatException ignored) {
        }
        boolean kicked = false;
        for (ClientState client : registry.getAllClients()) {
            boolean match = id >= 0 ? client.clientId() == id : wanted.equalsIgnoreCase(client.nickname());
            if (match && disconnectClient(client)) {
                kicked = true;
            }
        }
        return kicked;
    }

    /** Disconnects every client whose remote address matches the given IP address. */
    public int kickIp(String ip) {
        if (ip == null || ip.isBlank()) return 0;
        int kicked = 0;
        for (ClientState client : registry.getAllClients()) {
            if (client.address().getHostAddress().equals(ip.trim()) && disconnectClient(client)) {
                kicked++;
            }
        }
        return kicked;
    }

    /** Closes the connection of the client; false when no open connection belongs to it. */
    private boolean disconnectClient(ClientState client) {
        boolean found = false;
        for (ClientHandler handler : connections) {
            if (handler.matches(client)) {
                handler.disconnectNow();
                found = true;
            }
        }
        if (found) {
            log.info("Admin kick: client {} ({}) disconnected", client.nickname(),
                    Long.toUnsignedString(client.clientId()));
        }
        return found;
    }

    void registerConnection(ClientHandler handler) {
        connections.add(handler);
    }

    void unregisterConnection(ClientHandler handler) {
        connections.remove(handler);
    }

    /** Reloads the child-abuse keyword list (the embedded one for an empty path). Only new publications are checked. */
    public void reloadChildAbuseKeywords(String path) {
        abuseFilter.reload(path);
        log.info("Child abuse keywords reloaded from {}", path == null || path.isBlank() ? "the embedded list" : path);
    }

    private static boolean isConnectionEvent(String type) {
        return ClientEvent.CONNECTED.equals(type) || ClientEvent.DISCONNECTED.equals(type) || ClientEvent.LOGIN.equals(type);
    }

    private void setupDefaultListeners() {
        eventManager.subscribeAll(eventStatistics);
        eventManager.subscribeAll(event -> {
            // Connections, disconnections and logins stay at INFO; per-request events (each published file,
            // each search, each callback relay) only go to DEBUG: they still reach the admin event feed.
            if (event instanceof ClientEvent ce) {
                if (isConnectionEvent(ce.getType())) {
                    log.info("[CLIENT] {} - {} ({})", ce.getType(), ce.getUsername(), ce.getClientIp());
                } else {
                    log.debug("[CLIENT] {} - {} ({})", ce.getType(), ce.getUsername(), ce.getClientIp());
                }
            } else if (event instanceof FileEvent fe) {
                log.debug("[FILE] {} - {} ({})", fe.getType(), fe.getFileName(), fe.getFileHash());
            } else {
                log.info("[EVENT] {}: {}", event.getType(), event.getMessage());
            }
        });
    }

    /**
     * Starts the TCP server loop and the UDP responder.
     *
     * @throws IOException If the server cannot bind to the configured port.
     */
    public void start() throws IOException {
        relayFeed.start();
        // Relay mode: the relay server answers the searches, the fallback index needs its dictionary only when it does
        // not answer in time; read again then
        fileIndex.releaseDictionaries();
        if (ServerThreads.prioritiesApplied()) {
            boolean linuxUser = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("linux")
                    && !"root".equals(System.getProperty("user.name"));
            log.info("Thread priorities applied: admin > clients > searches > ingestion > maintenance{}", linuxUser
                    ? " (the admin tier stays at the clients' level unless the process has CAP_SYS_NICE)" : "");
        } else {
            log.warn("Thread priorities are ignored by Linux: start the JVM with -XX:ThreadPriorityPolicy=1 so that the "
                    + "admin interfaces and the clients come before searches, ingestion and maintenance");
        }
        // Bind server socket preferring IPv6 wildcard, fall back to IPv4 if not available
        ServerSocket ss = null;
        try {
            ss = new ServerSocket();
            ss.bind(new java.net.InetSocketAddress(java.net.InetAddress.getByName("::"), config.port()));
            ss.setSoTimeout(1000);
            log.info("JEmuleServer listening on port {} (bound to IPv6 wildcard)", config.port());
        } catch (IOException e) {
            // Fallback to IPv4 wildcard
            if (ss != null && !ss.isClosed()) {
                try {
                    ss.close();
                } catch (IOException ignored) {
                }
            }
            ss = new ServerSocket(config.port());
            ss.setSoTimeout(1000);
            log.info("JEmuleServer listening on port {} (bound to IPv4 wildcard)", config.port());
        }

        try {
            log.info("Virtual Threads ready for 50k+ concurrent clients");

            startIpFilterLoading();
            startServerMetLoading();
            // Relay mode: the relay server's file count and history, at once then every 5 minutes (maintenance tier)
            maintenance.scheduleWithFixedDelay(() -> {
                try {
                    if (serverRelay.endpoint() != null) relayIndexView.refresh();
                } catch (RuntimeException e) {
                    log.debug("Relay index refresh failed: {}", e.getMessage());
                }
            }, 0, RelayIndexView.REFRESH_MILLIS, TimeUnit.MILLISECONDS);
            // Curves of the admin panel: one sample now, then every 5 minutes (maintenance tier)
            maintenance.scheduleAtFixedRate(this::recordMetrics, 0, org.jemule.core.MetricsHistory.INTERVAL_MS,
                    TimeUnit.MILLISECONDS);
            // Curves of the Status view: one sample now, then every minute
            maintenance.scheduleAtFixedRate(() -> {
                try {
                    statusHistory.record(System.currentTimeMillis());
                } catch (RuntimeException e) {
                    log.warn("Could not record the status sample: {}", e.getMessage());
                }
            }, 0, org.jemule.core.StatusHistory.INTERVAL_MS, TimeUnit.MILLISECONDS);
            // The startup load is over (FileIndex reads the database in its constructor): the database file is now
            // compacted while the server runs, or the writes make it grow by about a gigabyte a day (maintenance tier)
            if (db != null) {
                maintenance.scheduleWithFixedDelay(db::compactOnline, 10, 10, TimeUnit.MINUTES);
                // Files not seen for fileRetentionDays: checked every hour, the first time an hour after the start
                // (clients reconnect and publish then), purged once a day by a thread of the maintenance tier
                maintenance.scheduleWithFixedDelay(() -> {
                    try {
                        if (running) filePurgeJob.runIfDue();
                    } catch (RuntimeException e) {
                        log.warn("File purge check failed: {}", e.getMessage());
                    }
                }, 1, 1, TimeUnit.HOURS);
            }
            startUdpResponder();
            startKadNode();
            startAdminInterface();

            while (running && !ss.isClosed()) {
                try {
                    Socket c = ss.accept();
                    if (!running) {
                        c.close();
                        break;
                    }
                    if (serverBans.isBanned(c.getInetAddress())) {
                        // A banned server is not taken as a client either (relay and index update sessions)
                        log.debug("Connection refused from banned server {}", c.getInetAddress().getHostAddress());
                        c.close();
                        continue;
                    }
                    if (registry.clientBans().refuseConnection(c.getInetAddress(), System.currentTimeMillis())) {
                        // Banned for a day for publishing files of a banned hash prefix (banClientsPublishingBannedHashes)
                        log.debug("Connection refused from banned client {}", c.getInetAddress().getHostAddress());
                        c.close();
                        continue;
                    }
                    c.setTcpNoDelay(true);
                    clientSockets.add(c);
                    executor.submit(() -> {
                        try {
                            new ClientHandler(c, config, registry, fileIndex, floodProtector, fakeFileDetector,
                                    eventManager, clientFactory, this).run();
                        } finally {
                            clientSockets.remove(c);
                        }
                    });
                } catch (java.net.SocketTimeoutException e) {
                    // Just a timeout, go back to loop start and check 'running'
                } catch (IOException e) {
                    if (running) log.error("Accept error: {}", e.getMessage());
                }
            }
        } finally {
            if (ss != null && !ss.isClosed()) try {
                ss.close();
            } catch (IOException ignored) {
            }
        }
    }

    private void startIpFilterLoading() {
        if (config.ipFilterPath() == null || config.ipFilterPath().isBlank()) return;
        ServerThreads.start(Tier.MAINTENANCE, "IpFilterLoad", () -> {
            try {
                ipFilter.loadFromFile(config.ipFilterPath());
            } catch (Exception e) {
                log.error("Could not load IP filter from {}: {}", config.ipFilterPath(), e.getMessage());
            }
            if (ipFilterUpdater != null) ipFilterUpdater.start();
        });
    }

    private void startServerMetLoading() {
        if (config.serverMetUrl().isBlank()) return;
        ServerThreads.start(Tier.MAINTENANCE, "ServerMetLoad", () -> {
            try {
                int added = ServerMetLoader.load(config.serverMetUrl(), serverGossip);
                log.info("Loaded {} new server candidates from server.met; existing candidates were retained", added);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                log.warn("Interrupted while loading server.met from {}", config.serverMetUrl());
            } catch (IOException | IllegalArgumentException e) {
                log.warn("Could not load server.met from {}: {}", config.serverMetUrl(), e.getMessage());
            }
        });
    }

    /** Handles one datagram, and may fail to answer it. */
    @FunctionalInterface
    interface UdpHandler {
        void handle(java.net.DatagramPacket packet) throws IOException;
    }

    /**
     * Receives on {@code socket}, which has a read timeout, while {@code running}. A datagram that cannot be handled or
     * answered is dropped alone: only a failure of the socket itself ends the loop, for the caller to bind it again.
     */
    static void serveUdp(java.net.DatagramSocket socket, java.util.function.BooleanSupplier running, UdpHandler handler)
            throws IOException {
        byte[] buf = new byte[4096];
        while (running.getAsBoolean()) {
            java.net.DatagramPacket p = new java.net.DatagramPacket(buf, buf.length);
            try {
                socket.receive(p);
            } catch (java.net.SocketTimeoutException e) {
                continue; // check 'running'
            }
            try {
                handler.handle(p);
            } catch (IOException e) {
                log.debug("UDP answer to {}:{} not sent: {}", p.getAddress(), p.getPort(), e.getMessage());
            } catch (RuntimeException e) {
                log.warn("UDP packet from {}:{} dropped: {}", p.getAddress(), p.getPort(), e.toString());
            }
        }
    }

    private void startUdpResponder() {
        // UDP on the TCP port, port + 4 (eMule's), port + 12 (crypt pings and obfuscated UDP) and port + 14 (the
        // obfuscated server-to-server port of Lugdunum, which sends its obfuscated gossip there)
        java.util.Set<Integer> ports = new java.util.LinkedHashSet<>();
        ports.add(config.port());
        if (config.port() <= 0xFFFF - 4) ports.add(config.port() + 4);
        if (config.port() <= 0xFFFF - 12) ports.add(config.port() + 12);
        if (config.port() <= 0xFFFF - 14) ports.add(config.port() + 14);

        // Server gossip polling is a regular operation: maintenance tier, through the port + 4 socket
        maintenance.scheduleWithFixedDelay(() -> {
            try {
                java.net.DatagramSocket gossipSocket = boundUdpSockets.get(config.port() + 4);
                if (running && gossipSocket != null) serverGossip.poll(gossipSocket, System.currentTimeMillis());
            } catch (RuntimeException e) {
                log.warn("Server gossip polling failed: {}", e.getMessage());
            }
        }, 1, 1, TimeUnit.SECONDS);
        // Cross-server NAT callback: the requests that waited for their target's 0x9F, and the answer resends
        maintenance.scheduleWithFixedDelay(() -> {
            try {
                if (running) natCallbackService.tick();
            } catch (RuntimeException e) {
                log.warn("NAT callback timer failed: {}", e.getMessage());
            }
        }, 250, 250, TimeUnit.MILLISECONDS);
        // One index update worker per verified server, started and stopped as the servers are verified or dropped
        maintenance.scheduleWithFixedDelay(() -> {
            try {
                if (running) serverIndexUpdater.refreshWorkers();
            } catch (RuntimeException e) {
                log.warn("Index update workers: {}", e.getMessage());
            }
        }, 2, 1, TimeUnit.MINUTES);

        for (int port : ports) {
            final int bindPort = port;
            executor.submit(() -> {
                while (running) {
                    java.net.DatagramSocket ds = null;
                    try {
                        // Prefer IPv6 wildcard; if unavailable, fallback to IPv4
                        try {
                            ds = new java.net.DatagramSocket(null);
                            ds.bind(new java.net.InetSocketAddress(java.net.InetAddress.getByName("::"), bindPort));
                            log.info("UDP Responder listening on port {} (IPv6 wildcard)", bindPort);
                        } catch (IOException e) {
                            if (ds != null && !ds.isClosed()) {
                                ds.close();
                            }
                            ds = new java.net.DatagramSocket(bindPort);
                            log.info("UDP Responder listening on port {} (IPv4 wildcard)", bindPort);
                        }

                        // Register bound socket so other threads can send via the same source port
                        boundUdpSockets.put(bindPort, ds);
                        // The wildcard is :: when the socket takes IPv6, 0.0.0.0 when the JVM or the system has none
                        if (ds.getLocalAddress() instanceof java.net.Inet6Address) ipv6UdpPorts.add(bindPort);

                        ds.setSoTimeout(1000);
                        final java.net.DatagramSocket socket = ds;
                        serveUdp(socket, () -> running, p -> handleUdp(socket, p));
                    } catch (IOException e) {
                        if (running) {
                            log.error("UDP Error on port {} (retrying in 5s): {}", bindPort, e.getMessage());
                            try {
                                Thread.sleep(5000);
                            } catch (InterruptedException ie) {
                                Thread.currentThread().interrupt();
                                break;
                            }
                        }
                    } finally {
                        if (ds != null) {
                            ipv6UdpPorts.remove(bindPort);
                            boundUdpSockets.remove(bindPort, ds);
                            if (!ds.isClosed()) ds.close();
                        }
                    }
                }
            });
        }
    }

    /**
     * Starts the embedded Kademlia node asynchronously. The server keeps working on its local index if the Kad UDP port
     * cannot be bound.
     */
    private void startKadNode() {
        if (kadNode == null) {
            log.info("Kademlia node disabled (kadEnabled=false)");
            return;
        }
        ServerThreads.start(Tier.MAINTENANCE, "KadStart", () -> {
            try {
                kadNode.start();
                if (kadNode.getConfig().forkSearchEnabled() && kadSearchBridge == null) {
                    KadSearchBridge bridge = kadNode.getSearchBridge();
                    bridge.setResultCacheTtl(this::remoteSearchCacheTtlMs);
                    kadSearchBridge = bridge;
                }
            } catch (IOException e) {
                log.error("Kad UDP port {} unavailable, Kademlia disabled: {}", kadNode.getUdpPort(), e.getMessage());
            }
        });
    }

    private void startAdminInterface() {
        ServerThreads.start(Tier.ADMIN, "AdminInterface", admin);
        if (config.adminPort() > 0) {
            ServerThreads.start(Tier.ADMIN, "AdminPort", this::serveAdminPort);
        }
        if (config.adminWebPort() > 0) {
            startWebPanel(adminWebPanel, config.adminWebPort());
        }
    }

    /**
     * Admin console over TCP, for a server running as a service without a terminal ("nc &lt;host&gt; &lt;adminPort&gt;").
     * Filtered at application level by {@link AdminAccessFilter}.
     */
    private void serveAdminPort() {
        ServerConfig current = config;
        int port = current.adminPort();
        if (port <= 0) return;
        InetAddress bindAddr;
        try {
            bindAddr = InetAddress.getByName(current.adminBindAddress());
        } catch (IOException e) {
            log.error("Invalid adminBindAddress {}: {}", current.adminBindAddress(), e.getMessage());
            bindAddr = InetAddress.getLoopbackAddress();
        }
        ServerSocket socket;
        try {
            socket = new ServerSocket(port, 5, bindAddr);
        } catch (IOException e) {
            log.error("Admin port {} unavailable: {}", port, e.getMessage());
            return;
        }
        adminSocket = socket;
        try (socket) {
            log.info("Admin console listening on {}:{}", socket.getInetAddress().getHostAddress(), port);
            while (running && adminSocket == socket) {
                Socket s = socket.accept();
                if (!adminAccessFilter.isAllowed(s.getInetAddress())) {
                    log.warn("Admin connection refused from {}: unauthorized IP or MAC", s.getRemoteSocketAddress());
                    try {
                        s.close();
                    } catch (IOException ignored) {
                    }
                    continue;
                }
                ServerThreads.start(Tier.ADMIN, "AdminSession", () -> {
                    try (s; var out = new java.io.PrintStream(s.getOutputStream(), true, java.nio.charset.StandardCharsets.UTF_8)) {
                        log.info("Admin session opened from {}", s.getRemoteSocketAddress());
                        new AdminInterface(admin, out).session(new java.io.BufferedReader(
                                new java.io.InputStreamReader(s.getInputStream(), java.nio.charset.StandardCharsets.UTF_8)), true);
                    } catch (IOException e) {
                        log.debug("Admin session closed: {}", e.getMessage());
                    }
                });
            }
        } catch (IOException e) {
            if (running && adminSocket == socket) {
                log.error("Admin port {} failed: {}", port, e.getMessage());
            }
        } finally {
            if (adminSocket == socket) adminSocket = null;
        }
    }

    /**
     * Destination of the answers to one UDP request; answers are obfuscated by {@code obfuscator} when it is not
     * {@code null}.
     */
    private record UdpReply(java.net.DatagramSocket socket, InetAddress address, int port,
                            java.util.function.UnaryOperator<byte[]> obfuscator) {
    }

    private void handleUdp(java.net.DatagramSocket ds, java.net.DatagramPacket p) throws IOException {
        if (p.getLength() < 2) return;
        // A banned server's status requests, searches, registrations and server lists are dropped silently
        if (serverBans.isBanned(p.getAddress())) return;
        byte[] recv = java.util.Arrays.copyOfRange(p.getData(), p.getOffset(), p.getOffset() + p.getLength());
        if (log.isDebugEnabled()) {
            log.debug("UDP recv {} bytes from {}:{} - {}", recv.length, p.getAddress(), p.getPort(), hex(recv, recv.length));
        }

        java.util.function.UnaryOperator<byte[]> obfuscator = null;
        if (recv[0] != Packet.PROTOCOL_ED2K) {
            // Obfuscated packet (CEncryptedDatagramSocket::EncryptSendServer), keyed with this client's server key;
            // other servers send theirs the same way
            int serverKey = org.jemule.security.UdpObfuscation.serverKeyFor(p.getAddress());
            byte[] plain = org.jemule.security.UdpObfuscation.decryptFromClient(recv, serverKey);
            ServerGossip.Decoded fromServer;
            if (plain != null && plain.length >= 2 && plain[0] == Packet.PROTOCOL_ED2K) {
                recv = plain;
                obfuscator = answer -> org.jemule.security.UdpObfuscation.encryptForClient(answer, serverKey);
            } else if ((fromServer = serverGossip.decodeObfuscated(p.getAddress(), recv, serverKey)) != null) {
                // A server answering the obfuscated handshake of the server gossip
                recv = fromServer.packet();
                obfuscator = fromServer.answerObfuscator();
            } else if (recv.length >= 4 && recv.length < 4 + 16 && ds.getLocalPort() == config.port() + 12) {
                // "Crypt ping" (CServerList::ServerStats): raw <challenge 4><random 0-15> sent to port+12;
                // the OP_GLOBSERVSTATRES answer is obfuscated with the challenge as base key.
                int challenge = ByteBuffer.wrap(recv, 0, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
                serverGossip.cryptPingReceived(p.getAddress(), p.getPort(), challenge, System.currentTimeMillis());
                UdpReply reply = new UdpReply(ds, p.getAddress(), p.getPort(),
                        answer -> org.jemule.security.UdpObfuscation.encryptForClient(answer, challenge));
                sendUdp(reply, buildGlobServStatRes(challenge, p.getAddress()), "STAT (crypt ping)");
                return;
            } else {
                log.debug("Dropping undecodable UDP packet ({} bytes) from {}", recv.length, p.getAddress());
                return;
            }
        }
        dispatchUdp(new UdpReply(ds, p.getAddress(), p.getPort(), obfuscator), recv);
    }

    private void dispatchUdp(UdpReply reply, byte[] recv) throws IOException {
        byte opcode = recv[1];
        if (opcode == (byte) 0x96) { // OP_GLOBSERVSTATREQ <challenge 4>
            if (recv.length < 6) return;
            int challenge = ByteBuffer.wrap(recv, 2, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            sendUdp(reply, buildGlobServStatRes(challenge, reply.address()), "STAT");
            // A server's probe: also answered obfuscated to its TCP+14 once its key is known (Lugdunum)
            serverGossip.statusRequested(reply.address(), reply.port(), challenge);
        } else if (opcode == (byte) 0xA2) { // OP_SERVER_DESC_REQ [<challenge 4>]
            int challenge = recv.length >= 6 ? ByteBuffer.wrap(recv, 2, 4).order(ByteOrder.LITTLE_ENDIAN).getInt() : 0;
            sendUdp(reply, buildServerDescPacket(challenge, reply.address()), "DESC");
        } else if (opcode == NatOpcodes.OP_NATT_KEEPALIVE) { // <user hash 16>, plain to port+4 or obfuscated
            // Over IPv6 only while that is offered: otherwise no IPv6 endpoint is kept, so none is ever handed out (#157)
            if (reply.address() instanceof java.net.Inet6Address
                    && (nattIpv6Features() & Tag.NATT_IPV6_KEEPALIVE) == 0) return;
            natCallbackService.handleKeepalive(java.util.Arrays.copyOfRange(recv, 2, recv.length), reply.address(),
                    reply.port(), reply.obfuscator() != null);
        } else if (opcode == NatOpcodes.OP_NAT_CALLBACKREQUEST) { // <target ID 4><requester ID 4>, obfuscated
            // Over IPv6 only the cross-server form exists, and only while it is offered (#158)
            if (reply.address() instanceof java.net.Inet6Address
                    && (nattIpv6Features() & Tag.NATT_IPV6_FOREIGN) == 0) return;
            natCallbackService.handleCallbackRequest(java.util.Arrays.copyOfRange(recv, 2, recv.length),
                    reply.address(), reply.port(), reply.obfuscator() != null, reply.socket());
        } else if (serverGossip.handle(reply.socket(), reply.address(), reply.port(), recv,
                reply.obfuscator(), publicIp, config.port(), System.currentTimeMillis())) {
            return;
        } else if (serverSearchBridge.handle(reply.address(), reply.port(), recv)) {
            return;
        } else if (serverSourceSearcher.handle(reply.address(), reply.port(), recv)) {
            return;
        } else if (opcode == (byte) 0x98 || opcode == (byte) 0x92 || opcode == (byte) 0x90) {
            // CPU-bound: evaluated and answered on a search thread, so that this port's status, description and
            // source requests do not wait behind it. Best effort: dropped while the search threads are too busy
            if (!searchExecutor.offer(() -> globalSearch(reply, opcode, recv))) {
                log.debug("UDP global search from {} dropped: search threads busy", reply.address().getHostAddress());
            }
        } else if (opcode == (byte) 0x9A) { // OP_GLOBGETSOURCES: <hash 16>[<hash 16>...] (up to 35 with SRV_UDPFLG_EXT_GETSOURCES)
            int hashCount = (recv.length - 2) / 16;
            if (hashCount < 1) return;
            log.debug("UDP Source Request from {} for {} file(s)", reply.address(), hashCount);

            // The client accepts several <hash><count>(<ID><port>)* blocks in one datagram, each further block
            // being preceded by its own <0xE3><0x9B> header (CUDPSocket::ProcessPacket, OP_GLOBFOUNDSOURCES).
            java.io.ByteArrayOutputStream datagram = new java.io.ByteArrayOutputStream();
            for (int h = 0; h < hashCount; h++) {
                byte[] hashBytes = java.util.Arrays.copyOfRange(recv, 2 + h * 16, 2 + (h + 1) * 16);
                String hash = org.jemule.network.handler.HandlerUtils.bytesToHashString(hashBytes);

                // A client of another server reaches a LowID of this one only by the cross-server callback (#126)
                var sources = fileIndex.getSources(hash, null, config.maxSourcesPerFile(),
                        s -> org.jemule.network.handler.SourceHandler.reachable(s)
                                && (s.isHighId() || natCallbackService.foreignSourceUsable(s)));
                if (sources.isEmpty()) continue;

                // ed2k IDs are IPv4 addresses (or LowIDs): an IPv6-only client (ID 0) is never handed out.
                byte[] block = org.jemule.network.handler.SourceHandler.encodeFoundSources(hashBytes, sources);
                if (datagram.size() > 0 && datagram.size() + 2 + block.length > MAX_UDP_PAYLOAD) {
                    sendUdp(reply, datagram.toByteArray(), "SRCS");
                    datagram.reset();
                }
                datagram.write(Packet.PROTOCOL_ED2K);
                datagram.write(0x9B); // OP_GLOBFOUNDSOURCES
                datagram.writeBytes(block);
            }
            if (datagram.size() > 0) {
                sendUdp(reply, datagram.toByteArray(), "SRCS");
            }
        }
    }

    /**
     * OP_GLOBSERVSTATRES as read by CUDPSocket::ProcessPacket:
     * <challenge 4><users 4><files 4><maxusers 4><softfiles 4><hardfiles 4><UDP flags 4><lowid users 4>
     * <UDP obfuscation port 2><TCP obfuscation port 2><server UDP key 4>. The key is specific to the client's IP.
     * Obfuscated UDP is received on port+12 (where eMule also sends its crypt pings); obfuscated TCP connections are
     * detected on the main port.
     */
    private byte[] buildGlobServStatRes(int challenge, InetAddress client) {
        ByteBuffer resp = ByteBuffer.allocate(42).order(ByteOrder.LITTLE_ENDIAN);
        resp.put(Packet.PROTOCOL_ED2K);
        resp.put((byte) 0x97); // OP_GLOBSERVSTATRES
        resp.putInt(challenge);
        resp.putInt(registry.size());
        resp.putInt(announcedFileCount());
        resp.putInt(config.maxUsers());
        resp.putInt(config.maxFilesPerUser()); // SoftFiles: distinct files indexed per client
        resp.putInt(org.jemule.network.handler.PublishHandler.HARD_FILES); // HardFiles: an OP_OFFERFILES must declare fewer
        resp.putInt(udpFlags());
        resp.putInt(registry.lowIdCount());
        resp.putShort((short) udpObfuscationPort()); // CServer::SetObfuscationPortUDP
        resp.putShort((short) config.port());        // CServer::SetObfuscationPortTCP
        resp.putInt(org.jemule.security.UdpObfuscation.serverKeyFor(client)); // server UDP key for this client
        return resp.array();
    }

    /**
     * Port receiving obfuscated UDP packets (also bound for eMule's crypt pings, sent to TCP port + 12).
     */
    private int udpObfuscationPort() {
        return config.port() + 12;
    }

    /**
     * eMule keeps at most MAX_RESULTS (100) results of a global search per server.
     */
    private static final int MAX_GLOBAL_SEARCH_RESULTS = 100;

    /**
     * Global (UDP) search sent by CSearchResultsWnd to every server of the client's list:
     * OP_GLOBSEARCHREQ (0x98) and OP_GLOBSEARCHREQ2 (0x92) carry the search tree, OP_GLOBSEARCHREQ3 (0x90)
     * prefixes it with a tag list whose CT_SERVER_UDPSEARCH_FLAGS (0x0E) announces large file support.
     * Each result is sent as an OP_GLOBSEARCHRES (0x99) block; several blocks, each with its own E3/99 header,
     * may share one datagram (CUDPSocket::ProcessPacket).
     */
    /** One OP_GLOBSEARCHRES block per file, several per datagram. */
    private void sendGlobalSearchResults(UdpReply reply, List<FileMetadata> results, boolean largeFiles) throws IOException {
        java.io.ByteArrayOutputStream datagram = new java.io.ByteArrayOutputStream();
        for (FileMetadata m : results) {
            if (!largeFiles && m.size() > 0xFFFFFFFFL) continue; // the requester cannot handle files > 4 GB
            if (fileIndex.isChildAbuse(m.hash(), m.name())) continue; // indexed before a keyword reload
            if (fileIndex.isBannedHash(m.hash())) continue; // indexed before its prefix was banned
            // Indexed before a name cleaning rule, perhaps
            byte[] item = org.jemule.network.handler.SearchHandler.encodeSearchResult(fileIndex.cleanedForClient(m));
            if (datagram.size() > 0 && datagram.size() + 2 + item.length > MAX_UDP_PAYLOAD) {
                sendUdp(reply, datagram.toByteArray(), "SEARCH");
                datagram.reset();
            }
            datagram.write(Packet.PROTOCOL_ED2K);
            datagram.write(0x99); // OP_GLOBSEARCHRES
            datagram.writeBytes(item);
        }
        if (datagram.size() > 0) {
            sendUdp(reply, datagram.toByteArray(), "SEARCH");
        }
    }

    /**
     * A UDP global search, on a search thread. The answer is sent from there: the datagram socket may be shared by
     * several threads, and the obfuscators of {@link UdpReply} keep no state between packets.
     */
    private void globalSearch(UdpReply reply, byte opcode, byte[] recv) {
        try {
            handleGlobalSearch(reply, opcode, recv);
        } catch (IOException e) {
            log.debug("Could not send the global search results to {}: {}", reply.address(), e.getMessage());
        }
    }

    private void handleGlobalSearch(UdpReply reply, byte opcode, byte[] recv) throws IOException {
        ByteBuffer buf = ByteBuffer.wrap(recv, 2, recv.length - 2).slice().order(ByteOrder.LITTLE_ENDIAN);
        boolean largeFiles = false;
        SearchQuery query;
        byte[] tree;
        try {
            if (opcode == (byte) 0x90) {
                for (Tag t : Tag.readList(buf)) {
                    if (t.name().equals("\u000E") && t.isInt() && (t.unsignedValue() & 0x01) != 0) { // SRVCAP_UDP_NEWTAGS_LARGEFILES
                        largeFiles = true;
                    }
                }
            }
            tree = new byte[buf.remaining()];
            buf.slice().get(tree);
            query = SearchQuery.parse(buf.slice());
            if (fileIndex.isChildAbuseQuery(query)) {
                // No answer, and not searched on Kad
                log.info("UDP global search from {} refused by the child abuse filter", reply.address().getHostAddress());
                return;
            }
        } catch (RuntimeException e) {
            log.debug("Malformed UDP search request from {}: {}", reply.address(), e.getMessage());
            return;
        }

        // Sent by another server for one of its clients: that server searches Kad and the other servers itself
        boolean fromServer = isPeerServer(reply.address());
        // Relay mode: answered by the relay server's index, unless the search comes from a server; by the local one
        // only when the relay server cannot answer
        java.util.concurrent.CompletableFuture<List<FileMetadata>> relayed = fromServer
                ? null : serverRelay.forkSearch(tree, 1);
        int localResults;
        if (relayed == null) {
            List<FileMetadata> results = localGlobalSearch(query);
            sendGlobalSearchResults(reply, results, largeFiles);
            localResults = results.size();
        } else {
            localResults = -1;
            SearchQuery activeQuery = query;
            boolean large = largeFiles;
            relayed.handle((found, error) -> found).thenAccept(found -> {
                List<FileMetadata> answer = found != null
                        ? found.stream().limit(MAX_GLOBAL_SEARCH_RESULTS).toList()
                        : localGlobalSearch(activeQuery);
                try {
                    sendGlobalSearchResults(reply, answer, large);
                } catch (IOException e) {
                    log.debug("Could not send the global search results to {}: {}", reply.address(), e.getMessage());
                }
            });
        }

        // Only searched on Kad: forwarding it to other eD2K servers could make it loop between servers
        GlobalSearchForwarder.Outcome outcome = fromServer ? globalSearchForwarder.fromServer()
                : globalSearchForwarder.forward(query, reply.address());
        log.info("UDP global search from {}: {} ({}, Kad: {})", reply.address().getHostAddress(),
                org.jemule.network.handler.HandlerUtils.sanitize(query.toString()),
                localResults < 0 ? "played on the relay server" : localResults + " local results",
                outcome.name().toLowerCase(java.util.Locale.ROOT).replace('_', ' '));
    }

    /** The local index's answer to a UDP global search; nothing when the search fails. */
    private List<FileMetadata> localGlobalSearch(SearchQuery query) {
        try {
            return fileIndex.searchComplex(query, Math.min(config.maxSearchResults(), MAX_GLOBAL_SEARCH_RESULTS));
        } catch (RuntimeException e) {
            log.debug("UDP global search failed: {}", e.getMessage());
            return List.of();
        }
    }

    /**
     * Keeps answers below the usual path MTU (the client reads up to 5000 bytes per datagram).
     */
    private static final int MAX_UDP_PAYLOAD = 1300;

    private void sendUdp(UdpReply reply, byte[] plain, String what) throws IOException {
        byte[] out = reply.obfuscator() != null ? reply.obfuscator().apply(plain) : plain;
        if (log.isDebugEnabled()) {
            log.debug("UDP send ({}{}) {} bytes to {}:{} - {}", what,
                    reply.obfuscator() != null ? ", obfuscated" : "",
                    out.length, reply.address(), reply.port(), hex(plain, plain.length));
        }
        reply.socket().send(new java.net.DatagramPacket(out, out.length, reply.address(), reply.port()));
    }

    // Hex dump helper for UDP debugging
    private static String hex(byte[] data, int len) {
        StringBuilder sb = new StringBuilder(len * 3);
        for (int i = 0; i < Math.min(len, data.length); i++) {
            sb.append(String.format("%02x ", data[i] & 0xFF));
        }
        return sb.toString().trim();
    }

    private byte[] buildServerDescPacket(int challenge, InetAddress client) {
        ServerConfig current = config;
        String sName = current.serverName();
        String sDesc = current.serverDescription();

        int maxUsers = current.maxUsers();

        int tcpFlags = Tag.SERVER_TCP_FLAGS;
        int udpFlags = udpFlags();

        java.util.List<org.jemule.protocol.Tag> tags = new java.util.ArrayList<>();
        tags.add(new org.jemule.protocol.Tag(org.jemule.protocol.Tag.TYPE_HASH, "\u0011", getServerHash())); // ST_SERVERHASH (mapped to version tag ID in some contexts, but usually hash is first)
        tags.add(new org.jemule.protocol.Tag(org.jemule.protocol.Tag.TYPE_INTEGER, org.jemule.protocol.Tag.NAME_MAXUSERS, maxUsers));
        tags.add(new org.jemule.protocol.Tag(org.jemule.protocol.Tag.TYPE_INTEGER, org.jemule.protocol.Tag.NAME_SOFTFILES, current.maxFilesPerUser()));
        tags.add(new org.jemule.protocol.Tag(org.jemule.protocol.Tag.TYPE_INTEGER, org.jemule.protocol.Tag.NAME_HARDFILES, org.jemule.network.handler.PublishHandler.HARD_FILES));

        tags.add(new org.jemule.protocol.Tag(org.jemule.protocol.Tag.TYPE_STRING, org.jemule.protocol.Tag.NAME_SERVERNAME, sName));
        tags.add(new org.jemule.protocol.Tag(org.jemule.protocol.Tag.TYPE_STRING, org.jemule.protocol.Tag.NAME_DESCRIPTION, sDesc));
        tags.add(new org.jemule.protocol.Tag(org.jemule.protocol.Tag.TYPE_INTEGER, org.jemule.protocol.Tag.NAME_SERVER_VERSION, org.jemule.Main.ESERVER_VERSION_INT));
        tags.add(new org.jemule.protocol.Tag(org.jemule.protocol.Tag.TYPE_INTEGER, org.jemule.protocol.Tag.NAME_LOWIDUSERS, registry.lowIdCount()));
        tags.add(new org.jemule.protocol.Tag(org.jemule.protocol.Tag.TYPE_INTEGER, org.jemule.protocol.Tag.NAME_UDPFLAGS, udpFlags));
        tags.add(new org.jemule.protocol.Tag(org.jemule.protocol.Tag.TYPE_INTEGER, org.jemule.protocol.Tag.NAME_UDP_KEY, org.jemule.security.UdpObfuscation.serverKeyFor(client)));
        tags.add(new org.jemule.protocol.Tag(org.jemule.protocol.Tag.TYPE_INTEGER, org.jemule.protocol.Tag.NAME_UDP_KEY_IP, (int) ClientState.ipToLong(client))); // IP the key is valid for
        tags.add(new org.jemule.protocol.Tag(org.jemule.protocol.Tag.TYPE_INTEGER, org.jemule.protocol.Tag.NAME_TCP_OBFUSCATION_PORT, config.port()));
        tags.add(new org.jemule.protocol.Tag(org.jemule.protocol.Tag.TYPE_INTEGER, org.jemule.protocol.Tag.NAME_UDPPORTOBFUSCATION, udpObfuscationPort()));
        // For the clients of other servers, which only ever ask for the cross-server callback over IPv6 (#158)
        tags.addAll(nattIpv6Tags(Tag.NATT_IPV6_FOREIGN));

        ByteBuffer resp = ByteBuffer.allocate(4096).order(ByteOrder.LITTLE_ENDIAN);
        resp.put(Packet.PROTOCOL_ED2K);
        resp.put((byte) 0xA3); // OP_SERVER_DESC_RES

        if (challenge != 0 && (challenge & 0xFFFF) == 0xF0FF) {
            // New format: <challenge 4><taglist>
            // Note: challenge must have 0xF0FF in the lower 16 bits to be recognized as "new format" by eMule
            resp.putInt(challenge);
            org.jemule.protocol.Tag.writeList(resp, tags);
        } else {
            // Old format: <name_len 2><name><desc_len 2><desc>
            byte[] nameBytes = sName.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            byte[] descBytes = sDesc.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            resp.putShort((short) nameBytes.length);
            resp.put(nameBytes);
            resp.putShort((short) descBytes.length);
            resp.put(descBytes);
        }

        resp.flip();
        byte[] outBuf = new byte[resp.remaining()];
        resp.get(outBuf);
        return outBuf;
    }

    /**
     * Exposes the internal file index (primarily for testing).
     */
    public FileIndex getFileIndex() {
        return fileIndex;
    }

    /** Samples of the index size and of the connected clients, for the curves of the admin panel. */
    org.jemule.core.MetricsHistory getMetricsHistory() {
        return metricsHistory;
    }

    /** The curves of the Status view (the figures of /api/status that change over time). */
    org.jemule.core.StatusHistory getStatusHistory() {
        return statusHistory;
    }

    /**
     * The figures of the Status view drawn over time: the levels as they are, the counts since the start as their
     * increase per sample. The other figures of /api/status (version, uptime, last purge, maximum heap, IP filter
     * ranges) stay in its table: a curve of them would say nothing.
     */
    private void registerStatusMetrics() {
        org.jemule.core.StatusHistory.Kind gauge = org.jemule.core.StatusHistory.Kind.GAUGE;
        org.jemule.core.StatusHistory.Kind counter = org.jemule.core.StatusHistory.Kind.COUNTER;
        Runtime runtime = Runtime.getRuntime();
        java.lang.management.OperatingSystemMXBean os = java.lang.management.ManagementFactory.getOperatingSystemMXBean();
        statusHistory
                .add("connectedClients", "Connected clients", "clients", gauge, registry::size)
                .add("lowIdClients", "LowID clients", "clients", gauge, registry::lowIdCount)
                .add("indexedFiles", "Indexed files", "files", gauge, fileIndex::fileCount)
                .add("heapUsedMb", "Heap used", "MB", gauge,
                        () -> (runtime.totalMemory() - runtime.freeMemory()) / 1024.0 / 1024.0)
                .add("systemLoad", "System load", "", gauge, () -> {
                    double load = os.getSystemLoadAverage();
                    return load < 0 ? Double.NaN : load; // negative: not available on this system
                })
                .add("clientIpsBanned", "Client IPs banned", "IPs", gauge,
                        () -> registry.clientBans().bannedIpCount(System.currentTimeMillis()))
                .add("clientConnectionsRefused", "Connections refused from banned IPs", "connections", counter,
                        () -> registry.clientBans().connectionsRefused())
                .add("clientNickLoginsRefused", "Logins refused for their nickname", "logins", counter,
                        () -> registry.clientBans().nickLoginsRefused())
                .add("clientPublishersBanned", "Clients banned for made-up hashes", "clients", counter,
                        () -> registry.clientBans().publishersBanned())
                .add("bannedHashFilesRefused", "Files of a banned hash prefix refused", "files", counter,
                        fileIndex::bannedHashRejectedCount)
                .add("databaseReopens", "Database reopens", "reopens", counter,
                        () -> db == null ? 0 : db.getReopenCount());
    }

    public org.jemule.core.OfferFilesV1 getOfferFilesV1() {
        return offerFilesV1;
    }

    private void recordMetrics() {
        try {
            // Relay mode: the files the clients can find, those of the relay server's index
            metricsHistory.record(System.currentTimeMillis(), announcedFileCount(), registry.size());
        } catch (RuntimeException e) {
            log.warn("Could not record the metrics sample: {}", e.getMessage());
        }
    }

    /**
     * Stops the server, shuts down executors, and closes the database. Only the first call does it: a later or
     * concurrent call (the JVM shutdown hook after the console 'stop') waits until that first call has finished.
     */
    public void stop() {
        if (!stopping.compareAndSet(false, true)) {
            // A second call (the shutdown hook after a console 'stop', whose end of the accept loop lets the JVM exit)
            // waits for the first one: the JVM must not halt before the index and the database are closed
            awaitHalted();
            return;
        }
        try {
            halt();
        } finally {
            halted.countDown();
        }
    }

    private void awaitHalted() {
        boolean interrupted = false;
        while (true) {
            try {
                halted.await();
                break;
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (interrupted) Thread.currentThread().interrupt();
    }

    private void halt() {
        running = false;
        stopAdminWeb = true;
        ServerSocket consoleSocket = adminSocket;
        adminSocket = null;
        if (consoleSocket != null) {
            try {
                consoleSocket.close();
            } catch (IOException e) {
                log.debug("Error closing the admin console: {}", e.getMessage());
            }
        }
        AdminWebPanel panel = adminWebPanel;
        if (panel != null) panel.close();
        maintenance.shutdownNow();
        natTimers.shutdownNow();
        serverSearchBridge.close();
        serverIndexUpdater.close();
        serverRelay.close();
        if (ipFilterUpdater != null) ipFilterUpdater.close();
        if (geoIp != null) geoIp.close();
        kadSearchBridge = null;
        if (kadNode != null) {
            kadNode.close();
        }
        // The clients leave together: the index takes their sources out in one pass when it closes
        fileIndex.prepareClose();
        clientSockets.forEach(socket -> {
            try {
                socket.close();
            } catch (IOException e) {
                log.debug("Error closing client socket during shutdown: {}", e.getMessage());
            }
        });
        executor.shutdown();
        try {
            if (!executor.awaitTermination(30, TimeUnit.SECONDS)) {
                // Interrupted only once the index is closed: an interrupt inside a write of the index could leave it
                // unclosed, for the next start to rebuild it from the database before opening the ports (#167)
                log.warn("Client handlers did not stop in time: the index and the database close without them");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        // The searches end before the index closes
        searchExecutor.close();
        // A renaming under way ends its window before the index and the database close
        nameCleaningJob.close();
        // A purge under way ends its batch, whose deletion the ingestion thread runs, before it closes
        filePurgeJob.close();
        // The files still waiting for ingestion are written before the database closes
        ingestion.close();
        // In relay mode they went to the feed, which posts what it can before stopping
        relayFeed.close();
        fileIndex.close();
        executor.shutdownNow();
        if (db != null) {
            try {
                db.close();
            } catch (SQLException e) {
                log.error("Error closing database: {}", e.getMessage());
            }
        }
        log.info("Server halted.");
    }
}