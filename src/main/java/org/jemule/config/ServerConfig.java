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

import java.util.Properties;

/**
 * Configuration parameters for the JEmuleServer.
 *
 * @param port                      The port to listen on for TCP/UDP connections.
 * @param maxPacketSize             Maximum allowed size for incoming packets.
 * @param maxSearchResults          Limit of results returned per search.
 * @param floodMaxRequestsPerSecond Anti-flood threshold per IP.
 * @param maxUsers                  Maximum concurrent users allowed on server.
 * @param maxFiles                  Maximum global indexed files.
 * @param maxFilesPerUser           Quota of files a single user can publish.
 * @param maxSourcesPerFile         Maximum sources returned per file request.
 * @param databasePath              Path to the H2 database file.
 * @param ipFilterPath              Path to the ipfilter.dat file.
 * @param fakeFileDetectionEnabled  Whether to enable heuristics for fake files.
 * @param cbFailureRateThreshold    Circuit Breaker: threshold percentage for opening.
 * @param cbMinimumNumberOfCalls    Circuit Breaker: min calls before calculating rate.
 * @param cbWaitDurationInSeconds   Circuit Breaker: how long to stay open.
 * @param childAbuseKeywordsPath    Keyword file of the child abuse filter (null: the embedded list).
 * @param adminPort                 Local TCP port of the admin console (0: disabled).
 * @param kad                       Configuration of the embedded Kademlia node (SFD 1.2).
 * @param adminBindAddress          Bind address for admin interfaces (default: 0.0.0.0).
 * @param adminAllowedIps           Allowed IPv4/IPv6 addresses or CIDR blocks (comma-separated).
 * @param adminAllowedMacs          Allowed MAC addresses (comma-separated, empty: disabled).
 * @param offerFiles                OFFERFILES v1 publication pace announced to the clients asking for it, and enforced.
 * @param kadSources                Kad source searches started by the clients' OP_GETSOURCES.
 * @param serverIndexUpdate         Index update from the eD2K index peers.
 * @param database                  Database type (H2 at databasePath, or MySQL) and MySQL connection.
 * @param relayFeed                 Files a relay server sends to the server it relays to.
 * @param remoteSearchCacheMinutes  Minutes the results of a Kad or eD2K server search are reused for the same search
 *                                  (0: every search is played again).
 * @param indexRefreshSeconds       Seconds between two refreshes of the file index: the writes reach the searches at
 *                                  most that late.
 * @param fileRetentionDays         Days a file nobody published nor found is kept before the daily purge removes it
 *                                  from the database and the index (0: never purged).
 * @param serverName                Name shown in the clients' server list (empty: {@link #DEFAULT_SERVER_NAME}).
 * @param serverDescription         Description shown in the clients' server list
 *                                  (empty: {@link #DEFAULT_SERVER_DESCRIPTION}).
 * @param natTraversal              Server-coordinated NAT traversal between LowID clients (Lugdunum NAT callback).
 * @param ipv6Sources               Publish the IPv6 address a client proved reachable as a source, to the clients that
 *                                  read IPv6 source records (doc/ipv6.md). Off by default, and off whatever its value
 *                                  when the JVM has no IPv6 ({@code java.net.preferIPv4Stack}).
 * @param obfuscatedFirewallCheck   Dial the HighID test and the IPv6 dial-back with eMule's client obfuscation first
 *                                  when the client announces the crypt layer (on by default); off, both are plain, and
 *                                  a client that requires the layer is not reached over IPv6, nor at all with
 *                                  eMuleQt's strict option.
 * @param welcomeMessage            OP_SERVERMESSAGE sent after the login, shown in the client's server info (empty:
 *                                  {@link #DEFAULT_WELCOME_MESSAGE}); {@code {version}} and {@code {id}} are replaced,
 *                                  {@code \n} starts a new line.
 * @param loginMessage              Further OP_SERVERMESSAGE sent right after the welcome message (empty: none), with
 *                                  the same placeholders.
 * @param sourceCountMaxAgeDays     Days the source count reported for a file (by Kad, another server, the relay
 *                                  server) is kept when nobody reports it again: the daily file purge then resets it
 *                                  to 0, the online sources here still counting (0: kept until the file is purged).
 * @param bannedHashPrefixes        Hexadecimal hash prefixes of files that do not exist on eD2K, made up by a gateway
 *                                  ({@link org.jemule.core.HashPrefixFilter}): refused by every ingestion channel and
 *                                  never sent in a search result (null: the default, empty: none).
 * @param bannedClientNicks         Nicknames whose logins are refused, comma-separated, each compared whole and
 *                                  without case (empty: none), e.g. {@code https://emule-qt.org}.
 * @param banClientsPublishingBannedHashes A client publishing a file of a banned hash prefix is disconnected and its
 *                                  IP refused for 24 hours, in memory ({@link org.jemule.core.ClientBans}); off, the
 *                                  file is only skipped.
 * @param geoIpUrl                  Country database of IP addresses (DB-IP "IP to Country Lite" CSV, gzipped or not;
 *                                  {@code {month}} is replaced by the month, yyyy-MM) used by the web panel to show
 *                                  the country of servers, peers and clients; refreshed monthly and cached next to the
 *                                  database (null: {@link #DEFAULT_GEO_IP_URL}, empty: no country).
 */
public record ServerConfig(
        int port,
        int maxPacketSize,
        int maxSearchResults,
        int floodMaxRequestsPerSecond,
        int maxUsers,
        int maxFiles,
        int maxFilesPerUser,
        int maxSourcesPerFile,
        String databasePath,
        String ipFilterPath,
        boolean fakeFileDetectionEnabled,

        // Circuit Breaker settings
        float cbFailureRateThreshold,
        int cbMinimumNumberOfCalls,
        int cbWaitDurationInSeconds,

        // Timeout settings
        int tcpKeepAliveTimeoutInSeconds,

        // Heartbeat settings
        int heartbeatIntervalSeconds,

        // Public IP (optional – null or empty means auto-detect)
        String publicIp,

        // HighID test: time allowed to connect to the client's listen port and get its OP_HELLOANSWER
        // (0 disables the test: every client gets a LowID)
        int lowIdCheckTimeoutSeconds,

        // Keyword file of the child abuse filter (optional – null or empty means the list embedded in the jar)
        String childAbuseKeywordsPath,

        // Admin console on a TCP port bound to the loopback address (0 disables it)
        int adminPort,

        // Embedded Kademlia node, forked searches and Kad file ingestion (null means KadConfig.DEFAULT)
        KadConfig kad,

        // Comma-separated IPv4 server seed endpoints in host:TCP-port form
        String serverPeers,

        // HTTP admin panel on the loopback address (0 disables it)
        int adminWebPort,

        // HTTPS server.met source merged into the candidate server list at startup
        String serverMetUrl,

        // Admin bind address (default: 0.0.0.0 to allow filtered remote connections, or 127.0.0.1)
        String adminBindAddress,

        // Allowed IPv4 / IPv6 addresses or CIDR blocks for admin interfaces (comma-separated, default: 127.0.0.1,::1)
        String adminAllowedIps,

        // Allowed MAC addresses for admin interfaces (comma-separated, empty: disabled)
        String adminAllowedMacs,

        // OFFERFILES v1: publication pace answered to clients asking for it (null means OfferFilesConfig.DEFAULT)
        OfferFilesConfig offerFiles,

        // Kad source searches for the clients' OP_GETSOURCES (null means KadSourcesConfig.DEFAULT)
        KadSourcesConfig kadSources,

        // Index update from the eD2K index peers (null means ServerIndexUpdateConfig.DEFAULT)
        ServerIndexUpdateConfig serverIndexUpdate,

        // Relay mode: eD2K server (host:TCP-port) whose index this server uses and feeds (empty: none)
        String relayServer,

        // H2 file at databasePath, or a MySQL server (null means DatabaseConfig.DEFAULT: H2)
        DatabaseConfig database,

        // Files a relay server sends to the server it relays to (null means RelayFeedConfig.DEFAULT)
        RelayFeedConfig relayFeed,

        // Minutes the results of a Kad or eD2K server search are reused for the same search (0 disables the cache)
        int remoteSearchCacheMinutes,

        // Seconds between two refreshes of the file index: new files and source counts reach the searches at most
        // that late. Each refresh rewrites the source counts of every index segment holding an updated file
        int indexRefreshSeconds,

        // Days a file nobody published nor found is kept before the daily purge removes it (0: never purged)
        int fileRetentionDays,

        // Name shown in the clients' server list (ST_SERVERNAME); empty means DEFAULT_SERVER_NAME
        String serverName,

        // Description shown in the clients' server list (ST_DESCRIPTION); empty means DEFAULT_SERVER_DESCRIPTION
        String serverDescription,

        // Server-coordinated NAT traversal between LowID clients (null means NatTraversalConfig.DEFAULT: all off)
        NatTraversalConfig natTraversal,

        // IPv6 source records (CT_MOD_IP_V6 0xAE, OP_IPV6_UPDATE 0x63), see doc/ipv6.md (off by default)
        boolean ipv6Sources,

        // HighID test and IPv6 dial-back obfuscated first for a client announcing the crypt layer (on by default)
        boolean obfuscatedFirewallCheck,

        // OP_SERVERMESSAGE after the login, shown in the client's server info; empty means DEFAULT_WELCOME_MESSAGE
        String welcomeMessage,

        // Further OP_SERVERMESSAGE right after the welcome message (rules, announcements); empty means none
        String loginMessage,

        // Days a source count nobody reported again is kept before the daily purge resets it to 0 (0 = kept)
        int sourceCountMaxAgeDays,

        // Hash prefixes of files made up by gateways, refused by every channel (null = the default, empty = none)
        String bannedHashPrefixes,

        // Login nicknames refused, comma-separated, compared without case (empty = none)
        String bannedClientNicks,

        // A client publishing a file of a banned hash prefix is disconnected and its IP refused for a day (on)
        boolean banClientsPublishingBannedHashes,

        // Country database of IP addresses for the web panel (null = the default, empty = none)
        String geoIpUrl
) {
    /**
     * Default time allowed for the HighID test, in seconds.
     */
    public static final int DEFAULT_LOWID_CHECK_TIMEOUT_SECONDS = 5;
    /** Welcome message when {@code welcomeMessage} is empty: the text sent before it was configurable. */
    public static final String DEFAULT_WELCOME_MESSAGE = "Welcome to JEmuleServer version {version}\\nYour ID is: {id}";
    public static final String DEFAULT_SERVER_MET_URL = "https://upd.emule-security.org/server.met";
    public static final String DEFAULT_IP_FILTER_PATH = "./ipfilter.dat";
    public static final String DEFAULT_ADMIN_BIND_ADDRESS = "0.0.0.0";
    public static final String DEFAULT_ADMIN_ALLOWED_IPS = "127.0.0.1,::1";
    public static final String DEFAULT_ADMIN_ALLOWED_MACS = "";
    /** Default time the results of a remote search are reused, in minutes. */
    public static final int DEFAULT_REMOTE_SEARCH_CACHE_MINUTES = 15;
    /** Longest time the results of a remote search are reused, in minutes (a day). */
    public static final int MAX_REMOTE_SEARCH_CACHE_MINUTES = 1440;
    /** Default time between two refreshes of the file index, in seconds. */
    public static final int DEFAULT_INDEX_REFRESH_SECONDS = 10;
    /** Longest time between two refreshes of the file index, in seconds. */
    public static final int MAX_INDEX_REFRESH_SECONDS = 600;
    /** Default time a file nobody published nor found is kept, in days (about six months). */
    public static final int DEFAULT_FILE_RETENTION_DAYS = 180;
    /** Longest time a file nobody published nor found is kept, in days (about a hundred years). */
    public static final int MAX_FILE_RETENTION_DAYS = 36_500;
    /** Default time a source count nobody reported again is kept, in days. */
    public static final int DEFAULT_SOURCE_COUNT_MAX_AGE_DAYS = 30;
    /** Name shown in the clients' server list when serverName is empty. */
    public static final String DEFAULT_SERVER_NAME = org.jemule.Main.SERVER_NAME;
    /** The free country database of DB-IP (CC BY 4.0), published monthly. */
    public static final String DEFAULT_GEO_IP_URL = "https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz";
    /** Description shown in the clients' server list when serverDescription is empty. */
    public static final String DEFAULT_SERVER_DESCRIPTION = org.jemule.Main.SERVER_DESCRIPTION;

    /**
     * Constructor without the HighID test timeout (uses {@link #DEFAULT_LOWID_CHECK_TIMEOUT_SECONDS}).
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, DEFAULT_LOWID_CHECK_TIMEOUT_SECONDS, null, 0);
    }

    /**
     * Constructor without the child abuse keyword file (uses the list embedded in the jar).
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, null, 0);
    }

    /**
     * Constructor without the Kademlia settings (uses {@link KadConfig#DEFAULT}).
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds, String childAbuseKeywordsPath, int adminPort) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, KadConfig.DEFAULT, "");
    }

    /**
     * Constructor retaining source compatibility for callers that provide Kademlia settings.
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds, String childAbuseKeywordsPath, int adminPort,
                        KadConfig kad) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, "");
    }

    /**
     * Constructor retaining source compatibility for callers that also provide gossip peers.
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds, String childAbuseKeywordsPath, int adminPort,
                        KadConfig kad, String serverPeers) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, 0);
    }

    /**
     * Constructor retaining source compatibility for callers that provide the web admin port.
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds, String childAbuseKeywordsPath, int adminPort,
                        KadConfig kad, String serverPeers, int adminWebPort) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                DEFAULT_SERVER_MET_URL);
    }

    /**
     * Constructor retaining source compatibility for callers that provide the server.met URL.
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds, String childAbuseKeywordsPath, int adminPort,
                        KadConfig kad, String serverPeers, int adminWebPort, String serverMetUrl) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, DEFAULT_ADMIN_BIND_ADDRESS, DEFAULT_ADMIN_ALLOWED_IPS, DEFAULT_ADMIN_ALLOWED_MACS);
    }

    /**
     * Constructor retaining source compatibility for callers that do not provide the OFFERFILES v1 limits.
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds, String childAbuseKeywordsPath, int adminPort,
                        KadConfig kad, String serverPeers, int adminWebPort, String serverMetUrl,
                        String adminBindAddress, String adminAllowedIps, String adminAllowedMacs) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, OfferFilesConfig.DEFAULT,
                KadSourcesConfig.DEFAULT, null);
    }

    /**
     * Constructor retaining source compatibility for callers that do not provide the file retention
     * (uses {@link #DEFAULT_FILE_RETENTION_DAYS}).
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds, String childAbuseKeywordsPath, int adminPort,
                        KadConfig kad, String serverPeers, int adminWebPort, String serverMetUrl,
                        String adminBindAddress, String adminAllowedIps, String adminAllowedMacs,
                        OfferFilesConfig offerFiles, KadSourcesConfig kadSources,
                        ServerIndexUpdateConfig serverIndexUpdate, String relayServer, DatabaseConfig database,
                        RelayFeedConfig relayFeed, int remoteSearchCacheMinutes, int indexRefreshSeconds) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources,
                serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds,
                DEFAULT_FILE_RETENTION_DAYS);
    }

    /**
     * Constructor retaining source compatibility for callers that do not provide the index refresh period
     * (uses {@link #DEFAULT_INDEX_REFRESH_SECONDS}).
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds, String childAbuseKeywordsPath, int adminPort,
                        KadConfig kad, String serverPeers, int adminWebPort, String serverMetUrl,
                        String adminBindAddress, String adminAllowedIps, String adminAllowedMacs,
                        OfferFilesConfig offerFiles, KadSourcesConfig kadSources,
                        ServerIndexUpdateConfig serverIndexUpdate, String relayServer, DatabaseConfig database,
                        RelayFeedConfig relayFeed, int remoteSearchCacheMinutes) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources,
                serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes,
                DEFAULT_INDEX_REFRESH_SECONDS);
    }

    /**
     * Constructor retaining source compatibility for callers that do not provide the remote search cache time
     * (uses {@link #DEFAULT_REMOTE_SEARCH_CACHE_MINUTES}).
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds, String childAbuseKeywordsPath, int adminPort,
                        KadConfig kad, String serverPeers, int adminWebPort, String serverMetUrl,
                        String adminBindAddress, String adminAllowedIps, String adminAllowedMacs,
                        OfferFilesConfig offerFiles, KadSourcesConfig kadSources,
                        ServerIndexUpdateConfig serverIndexUpdate, String relayServer, DatabaseConfig database,
                        RelayFeedConfig relayFeed) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources,
                serverIndexUpdate, relayServer, database, relayFeed, DEFAULT_REMOTE_SEARCH_CACHE_MINUTES);
    }

    /**
     * Constructor retaining source compatibility for callers that do not provide the relay feed settings.
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds, String childAbuseKeywordsPath, int adminPort,
                        KadConfig kad, String serverPeers, int adminWebPort, String serverMetUrl,
                        String adminBindAddress, String adminAllowedIps, String adminAllowedMacs,
                        OfferFilesConfig offerFiles, KadSourcesConfig kadSources,
                        ServerIndexUpdateConfig serverIndexUpdate, String relayServer, DatabaseConfig database) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources,
                serverIndexUpdate, relayServer, database, null);
    }

    /**
     * Constructor retaining source compatibility for callers that do not provide the database settings (H2).
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds, String childAbuseKeywordsPath, int adminPort,
                        KadConfig kad, String serverPeers, int adminWebPort, String serverMetUrl,
                        String adminBindAddress, String adminAllowedIps, String adminAllowedMacs,
                        OfferFilesConfig offerFiles, KadSourcesConfig kadSources,
                        ServerIndexUpdateConfig serverIndexUpdate, String relayServer) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources,
                serverIndexUpdate, relayServer, null);
    }

    /**
     * Constructor retaining source compatibility for callers that do not provide a relay server.
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds, String childAbuseKeywordsPath, int adminPort,
                        KadConfig kad, String serverPeers, int adminWebPort, String serverMetUrl,
                        String adminBindAddress, String adminAllowedIps, String adminAllowedMacs,
                        OfferFilesConfig offerFiles, KadSourcesConfig kadSources,
                        ServerIndexUpdateConfig serverIndexUpdate) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources,
                serverIndexUpdate, "");
    }

    /**
     * Constructor retaining source compatibility for callers that do not provide the Kad source search settings.
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds, String childAbuseKeywordsPath, int adminPort,
                        KadConfig kad, String serverPeers, int adminWebPort, String serverMetUrl,
                        String adminBindAddress, String adminAllowedIps, String adminAllowedMacs,
                        OfferFilesConfig offerFiles) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, KadSourcesConfig.DEFAULT, (ServerIndexUpdateConfig) null);
    }

    /**
     * Constructor retaining source compatibility for callers that do not provide the server name and description
     * (uses {@link #DEFAULT_SERVER_NAME} and {@link #DEFAULT_SERVER_DESCRIPTION}).
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds, String childAbuseKeywordsPath, int adminPort,
                        KadConfig kad, String serverPeers, int adminWebPort, String serverMetUrl,
                        String adminBindAddress, String adminAllowedIps, String adminAllowedMacs,
                        OfferFilesConfig offerFiles, KadSourcesConfig kadSources,
                        ServerIndexUpdateConfig serverIndexUpdate, String relayServer, DatabaseConfig database,
                        RelayFeedConfig relayFeed, int remoteSearchCacheMinutes, int indexRefreshSeconds,
                        int fileRetentionDays) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources,
                serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds,
                fileRetentionDays, null, null, NatTraversalConfig.DEFAULT, false, true, "", "",
                DEFAULT_SOURCE_COUNT_MAX_AGE_DAYS, null, "", true);
    }

    /**
     * Constructor retaining source compatibility for callers that do not provide the NAT traversal settings
     * (uses {@link NatTraversalConfig#DEFAULT}: all off).
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds, String childAbuseKeywordsPath, int adminPort,
                        KadConfig kad, String serverPeers, int adminWebPort, String serverMetUrl,
                        String adminBindAddress, String adminAllowedIps, String adminAllowedMacs,
                        OfferFilesConfig offerFiles, KadSourcesConfig kadSources,
                        ServerIndexUpdateConfig serverIndexUpdate, String relayServer, DatabaseConfig database,
                        RelayFeedConfig relayFeed, int remoteSearchCacheMinutes, int indexRefreshSeconds,
                        int fileRetentionDays, String serverName, String serverDescription) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources,
                serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds,
                fileRetentionDays, serverName, serverDescription, NatTraversalConfig.DEFAULT, false, true, "", "",
                DEFAULT_SOURCE_COUNT_MAX_AGE_DAYS, null, "", true);
    }

    /**
     * Constructor retaining source compatibility for callers that do not provide the IPv6 sources switch (off).
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds, String childAbuseKeywordsPath, int adminPort,
                        KadConfig kad, String serverPeers, int adminWebPort, String serverMetUrl,
                        String adminBindAddress, String adminAllowedIps, String adminAllowedMacs,
                        OfferFilesConfig offerFiles, KadSourcesConfig kadSources,
                        ServerIndexUpdateConfig serverIndexUpdate, String relayServer, DatabaseConfig database,
                        RelayFeedConfig relayFeed, int remoteSearchCacheMinutes, int indexRefreshSeconds,
                        int fileRetentionDays, String serverName, String serverDescription,
                        NatTraversalConfig natTraversal) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources,
                serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds,
                fileRetentionDays, serverName, serverDescription, natTraversal, false, true, "", "",
                DEFAULT_SOURCE_COUNT_MAX_AGE_DAYS, null, "", true);
    }

    /**
     * Constructor retaining source compatibility for callers that do not provide the obfuscated firewall check switch
     * (on).
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds, String childAbuseKeywordsPath, int adminPort,
                        KadConfig kad, String serverPeers, int adminWebPort, String serverMetUrl,
                        String adminBindAddress, String adminAllowedIps, String adminAllowedMacs,
                        OfferFilesConfig offerFiles, KadSourcesConfig kadSources,
                        ServerIndexUpdateConfig serverIndexUpdate, String relayServer, DatabaseConfig database,
                        RelayFeedConfig relayFeed, int remoteSearchCacheMinutes, int indexRefreshSeconds,
                        int fileRetentionDays, String serverName, String serverDescription,
                        NatTraversalConfig natTraversal, boolean ipv6Sources) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources,
                serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds,
                fileRetentionDays, serverName, serverDescription, natTraversal, ipv6Sources, true, "", "",
                DEFAULT_SOURCE_COUNT_MAX_AGE_DAYS, null, "", true);
    }

    /**
     * Constructor retaining source compatibility for callers that do not provide the login messages (the default
     * welcome message, no further message).
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds, String childAbuseKeywordsPath, int adminPort,
                        KadConfig kad, String serverPeers, int adminWebPort, String serverMetUrl,
                        String adminBindAddress, String adminAllowedIps, String adminAllowedMacs,
                        OfferFilesConfig offerFiles, KadSourcesConfig kadSources,
                        ServerIndexUpdateConfig serverIndexUpdate, String relayServer, DatabaseConfig database,
                        RelayFeedConfig relayFeed, int remoteSearchCacheMinutes, int indexRefreshSeconds,
                        int fileRetentionDays, String serverName, String serverDescription,
                        NatTraversalConfig natTraversal, boolean ipv6Sources, boolean obfuscatedFirewallCheck) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources,
                serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds,
                fileRetentionDays, serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck,
                "", "", DEFAULT_SOURCE_COUNT_MAX_AGE_DAYS, null, "", true);
    }

    /**
     * Constructor retaining source compatibility for callers that do not provide the source count settings
     * ({@link #DEFAULT_SOURCE_COUNT_MAX_AGE_DAYS}, {@link org.jemule.core.HashPrefixFilter#DEFAULT}).
     */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath, String ipFilterPath,
                        boolean fakeFileDetectionEnabled, float cbFailureRateThreshold, int cbMinimumNumberOfCalls,
                        int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds, int heartbeatIntervalSeconds,
                        String publicIp, int lowIdCheckTimeoutSeconds, String childAbuseKeywordsPath, int adminPort,
                        KadConfig kad, String serverPeers, int adminWebPort, String serverMetUrl,
                        String adminBindAddress, String adminAllowedIps, String adminAllowedMacs,
                        OfferFilesConfig offerFiles, KadSourcesConfig kadSources,
                        ServerIndexUpdateConfig serverIndexUpdate, String relayServer, DatabaseConfig database,
                        RelayFeedConfig relayFeed, int remoteSearchCacheMinutes, int indexRefreshSeconds,
                        int fileRetentionDays, String serverName, String serverDescription,
                        NatTraversalConfig natTraversal, boolean ipv6Sources, boolean obfuscatedFirewallCheck,
                        String welcomeMessage, String loginMessage) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources,
                serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds,
                fileRetentionDays, serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck,
                welcomeMessage, loginMessage, DEFAULT_SOURCE_COUNT_MAX_AGE_DAYS, null, "", true, null);
    }

    /** Constructor with the default country database ({@link #DEFAULT_GEO_IP_URL}). */
    public ServerConfig(int port, int maxPacketSize, int maxSearchResults, int floodMaxRequestsPerSecond, int maxUsers,
                        int maxFiles, int maxFilesPerUser, int maxSourcesPerFile, String databasePath,
                        String ipFilterPath, boolean fakeFileDetectionEnabled, float cbFailureRateThreshold,
                        int cbMinimumNumberOfCalls, int cbWaitDurationInSeconds, int tcpKeepAliveTimeoutInSeconds,
                        int heartbeatIntervalSeconds, String publicIp, int lowIdCheckTimeoutSeconds,
                        String childAbuseKeywordsPath, int adminPort, KadConfig kad, String serverPeers,
                        int adminWebPort, String serverMetUrl, String adminBindAddress, String adminAllowedIps,
                        String adminAllowedMacs, OfferFilesConfig offerFiles, KadSourcesConfig kadSources,
                        ServerIndexUpdateConfig serverIndexUpdate, String relayServer, DatabaseConfig database,
                        RelayFeedConfig relayFeed, int remoteSearchCacheMinutes, int indexRefreshSeconds,
                        int fileRetentionDays, String serverName, String serverDescription,
                        NatTraversalConfig natTraversal, boolean ipv6Sources, boolean obfuscatedFirewallCheck,
                        String welcomeMessage, String loginMessage, int sourceCountMaxAgeDays,
                        String bannedHashPrefixes, String bannedClientNicks, boolean banClientsPublishingBannedHashes) {
        this(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles, maxFilesPerUser,
                maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources,
                serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds,
                fileRetentionDays, serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck,
                welcomeMessage, loginMessage, sourceCountMaxAgeDays, bannedHashPrefixes, bannedClientNicks,
                banClientsPublishingBannedHashes, null);
    }

    public ServerConfig {
        geoIpUrl = geoIpUrl == null ? DEFAULT_GEO_IP_URL : geoIpUrl.strip();
        bannedClientNicks = bannedClientNicks == null ? "" : bannedClientNicks.strip();
        bannedHashPrefixes = bannedHashPrefixes == null ? org.jemule.core.HashPrefixFilter.DEFAULT
                : bannedHashPrefixes.strip();
        org.jemule.core.HashPrefixFilter.parse(bannedHashPrefixes); // throws when invalid
        if (sourceCountMaxAgeDays < 0 || sourceCountMaxAgeDays > MAX_FILE_RETENTION_DAYS) {
            throw new IllegalArgumentException("sourceCountMaxAgeDays must be between 0 (kept) and "
                    + MAX_FILE_RETENTION_DAYS);
        }
        welcomeMessage = welcomeMessage == null ? "" : welcomeMessage.strip();
        loginMessage = loginMessage == null ? "" : loginMessage.strip();
        serverName = serverName == null || serverName.isBlank() ? DEFAULT_SERVER_NAME : serverName.trim();
        serverDescription = serverDescription == null || serverDescription.isBlank()
                ? DEFAULT_SERVER_DESCRIPTION : serverDescription.trim();
        if (kad == null) {
            kad = KadConfig.DEFAULT;
        }
        if (serverPeers == null) {
            serverPeers = "";
        }
        if (serverMetUrl == null) {
            serverMetUrl = "";
        }
        if (adminBindAddress == null || adminBindAddress.isBlank()) {
            adminBindAddress = DEFAULT_ADMIN_BIND_ADDRESS;
        }
        if (adminAllowedIps == null) {
            adminAllowedIps = DEFAULT_ADMIN_ALLOWED_IPS;
        }
        if (natTraversal == null) {
            natTraversal = NatTraversalConfig.DEFAULT;
        }
        if (adminAllowedMacs == null) {
            adminAllowedMacs = DEFAULT_ADMIN_ALLOWED_MACS;
        }
        if (offerFiles == null) {
            offerFiles = OfferFilesConfig.DEFAULT;
        }
        if (kadSources == null) {
            kadSources = KadSourcesConfig.DEFAULT;
        }
        if (serverIndexUpdate == null) {
            serverIndexUpdate = ServerIndexUpdateConfig.DEFAULT;
        }
        if (database == null) {
            database = DatabaseConfig.DEFAULT;
        }
        if (relayFeed == null) {
            relayFeed = RelayFeedConfig.DEFAULT;
        }
        relayServer = relayServer == null ? "" : relayServer.trim();
        if (!relayServer.isEmpty() && !relayServer.matches("[^\\s:,]+:\\d{1,5}")) {
            throw new IllegalArgumentException("relayServer must be host:port, got " + relayServer);
        }
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Port must be between 1 and 65535");
        }
        if (remoteSearchCacheMinutes < 0 || remoteSearchCacheMinutes > MAX_REMOTE_SEARCH_CACHE_MINUTES) {
            throw new IllegalArgumentException("remoteSearchCacheMinutes must be between 0 (disabled) and "
                    + MAX_REMOTE_SEARCH_CACHE_MINUTES);
        }
        if (indexRefreshSeconds < 1 || indexRefreshSeconds > MAX_INDEX_REFRESH_SECONDS) {
            throw new IllegalArgumentException("indexRefreshSeconds must be between 1 and " + MAX_INDEX_REFRESH_SECONDS);
        }
        if (fileRetentionDays < 0 || fileRetentionDays > MAX_FILE_RETENTION_DAYS) {
            throw new IllegalArgumentException("fileRetentionDays must be between 0 (never purged) and "
                    + MAX_FILE_RETENTION_DAYS);
        }
        if (adminPort < 0 || adminPort > 65535) {
            throw new IllegalArgumentException("adminPort must be between 0 (disabled) and 65535");
        }
        if (adminWebPort < 0 || adminWebPort > 65535) {
            throw new IllegalArgumentException("adminWebPort must be between 0 (disabled) and 65535");
        }
        if (port < 1024) {
            // Non-blocking warning for privileged ports
            System.err.println("[WARNING] Running on a privileged port (" + port + "). This might require root privileges.");
        }
    }

    /**
     * Default configuration for a standard eMule server.
     */
    public static final ServerConfig DEFAULT = new ServerConfig(
            4661,
            2 * 1024 * 1024,
            300,
            50,
            1000000,
            2000000,
            5000,
            200,
            "./jemule_db",
            DEFAULT_IP_FILTER_PATH,
            true,
            50.0f,
            10,
            60,
            1800,
            120,
            null
    ).withAdminWebPort(8080);

    /**
     * Same configuration listening on another port.
     */
    public ServerConfig withPort(int newPort) {
        return new ServerConfig(newPort, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled,
                cbFailureRateThreshold, cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds,
                heartbeatIntervalSeconds, publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad,
                serverPeers, adminWebPort, serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources, serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays, serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    /**
     * Same configuration with other Kademlia settings.
     */
    public ServerConfig withKad(KadConfig newKad) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled,
                cbFailureRateThreshold, cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds,
                heartbeatIntervalSeconds, publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, newKad,
                serverPeers, adminWebPort, serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources, serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays, serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    /**
     * Same configuration with relative database / IP filter / keyword file paths resolved against the given directory.
     */
    public ServerConfig withPathsRelativeTo(java.nio.file.Path baseDir) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, resolve(baseDir, databasePath), resolve(baseDir, ipFilterPath),
                fakeFileDetectionEnabled, cbFailureRateThreshold, cbMinimumNumberOfCalls, cbWaitDurationInSeconds,
                tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds, publicIp, lowIdCheckTimeoutSeconds,
                resolve(baseDir, childAbuseKeywordsPath), adminPort, kad, serverPeers, adminWebPort, serverMetUrl,
                adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources, serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays, serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    public ServerConfig withAdminPort(int newAdminPort) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled,
                cbFailureRateThreshold, cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds,
                heartbeatIntervalSeconds, publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, newAdminPort, kad,
                serverPeers, adminWebPort, serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources, serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays, serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    public ServerConfig withAdminWebPort(int newAdminWebPort) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled,
                cbFailureRateThreshold, cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds,
                heartbeatIntervalSeconds, publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad,
                serverPeers, newAdminWebPort, serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources, serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays, serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    public ServerConfig withServerMetUrl(String newServerMetUrl) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                newServerMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources, serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays, serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    public ServerConfig withAdminBindAddress(String newAdminBindAddress) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, newAdminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources, serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays, serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    public ServerConfig withAdminAllowedIps(String newAdminAllowedIps) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, newAdminAllowedIps, adminAllowedMacs, offerFiles, kadSources, serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays, serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    public ServerConfig withAdminAllowedMacs(String newAdminAllowedMacs) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, newAdminAllowedMacs, offerFiles, kadSources, serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays, serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    public ServerConfig withKadSources(KadSourcesConfig newKadSources) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, newKadSources, serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays, serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    public ServerConfig withServerIndexUpdate(ServerIndexUpdateConfig newServerIndexUpdate) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources,
                newServerIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays, serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    public ServerConfig withOfferFiles(OfferFilesConfig newOfferFiles) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, newOfferFiles, kadSources, serverIndexUpdate, relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays, serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    /** Same configuration in relay mode for {@code newRelayServer} (empty: no relay mode). */
    public ServerConfig withRelay(String newRelayServer, RelayFeedConfig newRelayFeed) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources, serverIndexUpdate,
                newRelayServer, database, newRelayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays, serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    /** Same configuration reusing the results of a remote search for {@code minutes} minutes (0: never). */
    public ServerConfig withRemoteSearchCacheMinutes(int minutes) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources, serverIndexUpdate,
                relayServer, database, relayFeed, minutes, indexRefreshSeconds, fileRetentionDays, serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    /** Same configuration refreshing the file index every {@code seconds} seconds. */
    public ServerConfig withIndexRefreshSeconds(int seconds) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources, serverIndexUpdate,
                relayServer, database, relayFeed, remoteSearchCacheMinutes, seconds, fileRetentionDays, serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    /** Same configuration keeping a file nobody published nor found for {@code days} days (0: never purged). */
    public ServerConfig withFileRetentionDays(int days) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources, serverIndexUpdate,
                relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, days, serverName,
                serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    /** Same configuration with another name and description in the clients' server list (empty: the defaults). */
    public ServerConfig withServerIdentity(String name, String description) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources, serverIndexUpdate,
                relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays, name,
                description, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    /** Same configuration with other NAT traversal settings. */
    public ServerConfig withNatTraversal(NatTraversalConfig newNatTraversal) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources, serverIndexUpdate,
                relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays,
                serverName, serverDescription, newNatTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    /** Same configuration publishing the proved IPv6 addresses of the clients as sources, or not. */
    public ServerConfig withIpv6Sources(boolean enabled) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources, serverIndexUpdate,
                relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays,
                serverName, serverDescription, natTraversal, enabled, obfuscatedFirewallCheck, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    /** Same configuration with the HighID test and the IPv6 dial-back obfuscated first, or plain only. */
    public ServerConfig withObfuscatedFirewallCheck(boolean enabled) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources, serverIndexUpdate,
                relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays,
                serverName, serverDescription, natTraversal, ipv6Sources, enabled, welcomeMessage, loginMessage, sourceCountMaxAgeDays,
                bannedHashPrefixes, bannedClientNicks, banClientsPublishingBannedHashes, geoIpUrl);
    }

    /**
     * Same configuration resetting the source counts not reported for {@code maxAgeDays} days (0: kept), and refusing
     * the files whose hash starts with one of {@code prefixes} (empty: none).
     */
    public ServerConfig withSourceCountSettings(int maxAgeDays, String prefixes) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources, serverIndexUpdate,
                relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays,
                serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage,
                loginMessage, maxAgeDays, prefixes == null ? "" : prefixes, bannedClientNicks,
                banClientsPublishingBannedHashes, geoIpUrl);
    }

    /**
     * Same configuration refusing the logins of the nicknames {@code nicks} (comma-separated, empty: none), and
     * banning for a day the clients publishing a file of a banned hash prefix, or not.
     */
    public ServerConfig withClientBans(String nicks, boolean banPublishers) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources, serverIndexUpdate,
                relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays,
                serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcomeMessage,
                loginMessage, sourceCountMaxAgeDays, bannedHashPrefixes, nicks, banPublishers, geoIpUrl);
    }

    /** Same configuration with other login messages (empty welcome: the default one; empty login: none). */
    public ServerConfig withLoginMessages(String welcome, String login) {
        return new ServerConfig(port, maxPacketSize, maxSearchResults, floodMaxRequestsPerSecond, maxUsers, maxFiles,
                maxFilesPerUser, maxSourcesPerFile, databasePath, ipFilterPath, fakeFileDetectionEnabled, cbFailureRateThreshold,
                cbMinimumNumberOfCalls, cbWaitDurationInSeconds, tcpKeepAliveTimeoutInSeconds, heartbeatIntervalSeconds,
                publicIp, lowIdCheckTimeoutSeconds, childAbuseKeywordsPath, adminPort, kad, serverPeers, adminWebPort,
                serverMetUrl, adminBindAddress, adminAllowedIps, adminAllowedMacs, offerFiles, kadSources, serverIndexUpdate,
                relayServer, database, relayFeed, remoteSearchCacheMinutes, indexRefreshSeconds, fileRetentionDays,
                serverName, serverDescription, natTraversal, ipv6Sources, obfuscatedFirewallCheck, welcome, login,
                sourceCountMaxAgeDays, bannedHashPrefixes, bannedClientNicks,
                banClientsPublishingBannedHashes, geoIpUrl);
    }

    /**
     * Rooted paths are kept as they are, including "\dir" or "/dir" on Windows, which are not absolute there.
     */
    private static String resolve(java.nio.file.Path baseDir, String path) {
        if (path == null || path.isBlank() || java.nio.file.Paths.get(path).getRoot() != null) return path;
        return baseDir.resolve(path).normalize().toString();
    }

    /**
     * Serializes this configuration to the key/value pairs of {@code server.properties}. Keys not listed by
     * {@link ConfigParameter} are not written.
     */
    public java.util.Map<String, String> toProperties() {
        java.util.Map<String, String> props = new java.util.LinkedHashMap<>();
        props.put("serverName", serverName);
        props.put("serverDescription", serverDescription);
        props.put("port", String.valueOf(port));
        props.put("maxPacketSize", String.valueOf(maxPacketSize));
        props.put("maxSearchResults", String.valueOf(maxSearchResults));
        props.put("remoteSearchCacheMinutes", String.valueOf(remoteSearchCacheMinutes));
        props.put("indexRefreshSeconds", String.valueOf(indexRefreshSeconds));
        props.put("floodMaxRequestsPerSecond", String.valueOf(floodMaxRequestsPerSecond));
        props.put("maxUsers", String.valueOf(maxUsers));
        props.put("maxFiles", String.valueOf(maxFiles));
        props.put("maxFilesPerUser", String.valueOf(maxFilesPerUser));
        props.put("maxSourcesPerFile", String.valueOf(maxSourcesPerFile));
        props.put("fileRetentionDays", String.valueOf(fileRetentionDays));
        props.put("databasePath", databasePath);
        props.put("ipFilterPath", ipFilterPath == null ? "" : ipFilterPath);
        props.put("fakeFileDetectionEnabled", String.valueOf(fakeFileDetectionEnabled));
        props.put("cbFailureRateThreshold", String.valueOf(cbFailureRateThreshold));
        props.put("cbMinimumNumberOfCalls", String.valueOf(cbMinimumNumberOfCalls));
        props.put("cbWaitDurationInSeconds", String.valueOf(cbWaitDurationInSeconds));
        props.put("tcpKeepAliveTimeoutInSeconds", String.valueOf(tcpKeepAliveTimeoutInSeconds));
        props.put("heartbeatIntervalSeconds", String.valueOf(heartbeatIntervalSeconds));
        props.put("publicIp", publicIp == null ? "" : publicIp);
        props.put("lowIdCheckTimeoutSeconds", String.valueOf(lowIdCheckTimeoutSeconds));
        props.put("childAbuseKeywordsPath", childAbuseKeywordsPath == null ? "" : childAbuseKeywordsPath);
        props.put("adminPort", String.valueOf(adminPort));
        props.put("adminWebPort", String.valueOf(adminWebPort));
        props.put("adminBindAddress", adminBindAddress == null ? "" : adminBindAddress);
        props.put("adminAllowedIps", adminAllowedIps == null ? "" : adminAllowedIps);
        props.put("adminAllowedMacs", adminAllowedMacs == null ? "" : adminAllowedMacs);
        props.put("serverPeers", serverPeers == null ? "" : serverPeers);
        props.put("serverMetUrl", serverMetUrl == null ? "" : serverMetUrl);
        props.put("kadEnabled", String.valueOf(kad.enabled()));
        props.put("kadPort", String.valueOf(kad.port()));
        props.put("kadBootstrapFromClients", String.valueOf(kad.bootstrapFromClients()));
        props.put("kadMaxRoutingContacts", String.valueOf(kad.maxRoutingContacts()));
        props.put("kadForkSearchEnabled", String.valueOf(kad.forkSearchEnabled()));
        props.put("kadSearchTimeoutSeconds", String.valueOf(kad.searchTimeoutSeconds()));
        props.put("kadAutoIngestToH2", String.valueOf(kad.autoIngestToH2()));
        props.put("kadMinSourcesForIngest", String.valueOf(kad.minSourcesForIngest()));
        props.put("kadNodesUrls", kad.nodesUrls() == null ? "" : kad.nodesUrls());
        props.put("kadForkGlobalSearches", String.valueOf(kad.forkGlobalSearches()));
        props.put("kadWordSearchMinBytes", String.valueOf(kad.wordSearchMinBytes()));
        props.put("offerFilesV1Enabled", String.valueOf(offerFiles.enabled()));
        props.put("offerFilesBatchMax", String.valueOf(offerFiles.batchMax()));
        props.put("offerFilesMinIntervalMs", String.valueOf(offerFiles.minIntervalMs()));
        props.put("offerFilesGlobalRecordsPerSec", String.valueOf(offerFiles.globalRecordsPerSec()));
        props.put("kadSourceSearchEnabled", String.valueOf(kadSources.enabled()));
        props.put("kadSourceSearchMinLocal", String.valueOf(kadSources.minLocalSources()));
        props.put("kadSourceSearchesPerMinute", String.valueOf(kadSources.searchesPerMinute()));
        props.put("serverIndexUpdateEnabled", String.valueOf(serverIndexUpdate.enabled()));
        props.put("serverIndexUpdateMaxPerHour", String.valueOf(serverIndexUpdate.maxPerHour()));
        props.put("serverIndexUpdateMaxPerDay", String.valueOf(serverIndexUpdate.maxPerDay()));
        props.put("serverIndexUpdateMinSources", String.valueOf(serverIndexUpdate.minSources()));
        props.put("relayServer", relayServer == null ? "" : relayServer);
        props.put("relayFeedPort", String.valueOf(relayFeed.port()));
        props.put("relayClients", relayFeed.clients());
        // Not a ConfigParameter, so never shown nor written by the admin panel: only kept for fromProperties
        props.put("relayToken", relayFeed.token());
        props.put("databaseType", database.type().name().toLowerCase(java.util.Locale.ROOT));
        props.put("databaseUrl", database.url());
        props.put("databaseUser", database.user());
        // Not a ConfigParameter, so never shown nor written by the admin panel: only kept for fromProperties
        props.put("databasePassword", database.password());
        props.put("databaseImportFromH2", String.valueOf(database.importFromH2()));
        props.put("natCallback", String.valueOf(natTraversal.natCallback()));
        props.put("natCallbackToken", String.valueOf(natTraversal.natCallbackToken()));
        props.put("natHolePunch", String.valueOf(natTraversal.natHolePunch()));
        props.put("natCallbackCrossServer", String.valueOf(natTraversal.natCallbackCrossServer()));
        props.put("publicIpv6", natTraversal.publicIpv6());
        props.put("ipv6Sources", String.valueOf(ipv6Sources));
        props.put("obfuscatedFirewallCheck", String.valueOf(obfuscatedFirewallCheck));
        props.put("welcomeMessage", welcomeMessage);
        props.put("loginMessage", loginMessage);
        props.put("sourceCountMaxAgeDays", String.valueOf(sourceCountMaxAgeDays));
        props.put("bannedHashPrefixes", bannedHashPrefixes);
        props.put("bannedClientNicks", bannedClientNicks);
        props.put("banClientsPublishingBannedHashes", String.valueOf(banClientsPublishingBannedHashes));
        props.put("geoIpUrl", geoIpUrl);
        return props;
    }

    /**
     * The value of one configuration parameter, as it would be written to {@code server.properties}.
     */
    public Object value(ConfigParameter parameter) {
        return toProperties().get(parameter.key());
    }

    /**
     * Creates a ServerConfig from a Properties object, using DEFAULT values for missing keys.
     */
    public static ServerConfig fromProperties(Properties props) {
        return new ServerConfig(
                Integer.parseInt(props.getProperty("port", String.valueOf(DEFAULT.port()))),
                Integer.parseInt(props.getProperty("maxPacketSize", String.valueOf(DEFAULT.maxPacketSize()))),
                Integer.parseInt(props.getProperty("maxSearchResults", String.valueOf(DEFAULT.maxSearchResults()))),
                Integer.parseInt(props.getProperty("floodMaxRequestsPerSecond", String.valueOf(DEFAULT.floodMaxRequestsPerSecond()))),
                Integer.parseInt(props.getProperty("maxUsers", String.valueOf(DEFAULT.maxUsers()))),
                Integer.parseInt(props.getProperty("maxFiles", String.valueOf(DEFAULT.maxFiles()))),
                Integer.parseInt(props.getProperty("maxFilesPerUser", String.valueOf(DEFAULT.maxFilesPerUser()))),
                Integer.parseInt(props.getProperty("maxSourcesPerFile", String.valueOf(DEFAULT.maxSourcesPerFile()))),
                props.getProperty("databasePath", DEFAULT.databasePath()),
                props.getProperty("ipFilterPath", DEFAULT.ipFilterPath()),
                Boolean.parseBoolean(props.getProperty("fakeFileDetectionEnabled", String.valueOf(DEFAULT.fakeFileDetectionEnabled()))),
                Float.parseFloat(props.getProperty("cbFailureRateThreshold", String.valueOf(DEFAULT.cbFailureRateThreshold()))),
                Integer.parseInt(props.getProperty("cbMinimumNumberOfCalls", String.valueOf(DEFAULT.cbMinimumNumberOfCalls()))),
                Integer.parseInt(props.getProperty("cbWaitDurationInSeconds", String.valueOf(DEFAULT.cbWaitDurationInSeconds()))),
                Integer.parseInt(props.getProperty("tcpKeepAliveTimeoutInSeconds", String.valueOf(DEFAULT.tcpKeepAliveTimeoutInSeconds()))),
                Integer.parseInt(props.getProperty("heartbeatIntervalSeconds", String.valueOf(DEFAULT.heartbeatIntervalSeconds()))),
                props.getProperty("publicIp", DEFAULT.publicIp()),
                Integer.parseInt(props.getProperty("lowIdCheckTimeoutSeconds", String.valueOf(DEFAULT.lowIdCheckTimeoutSeconds()))),
                props.getProperty("childAbuseKeywordsPath", DEFAULT.childAbuseKeywordsPath()),
                Integer.parseInt(props.getProperty("adminPort", String.valueOf(DEFAULT.adminPort()))),
                KadConfig.fromProperties(props),
                props.getProperty("serverPeers", DEFAULT.serverPeers()),
                Integer.parseInt(props.getProperty("adminWebPort", String.valueOf(DEFAULT.adminWebPort()))),
                props.getProperty("serverMetUrl", DEFAULT.serverMetUrl()),
                props.getProperty("adminBindAddress", DEFAULT.adminBindAddress()),
                props.getProperty("adminAllowedIps", DEFAULT.adminAllowedIps()),
                props.getProperty("adminAllowedMacs", DEFAULT.adminAllowedMacs()),
                OfferFilesConfig.fromProperties(props),
                KadSourcesConfig.fromProperties(props),
                ServerIndexUpdateConfig.fromProperties(props),
                props.getProperty("relayServer", DEFAULT.relayServer()),
                DatabaseConfig.fromProperties(props),
                RelayFeedConfig.fromProperties(props),
                Integer.parseInt(props.getProperty("remoteSearchCacheMinutes",
                        String.valueOf(DEFAULT_REMOTE_SEARCH_CACHE_MINUTES)).trim()),
                Integer.parseInt(props.getProperty("indexRefreshSeconds",
                        String.valueOf(DEFAULT_INDEX_REFRESH_SECONDS)).trim()),
                Integer.parseInt(props.getProperty("fileRetentionDays",
                        String.valueOf(DEFAULT_FILE_RETENTION_DAYS)).trim()),
                props.getProperty("serverName", ""),
                props.getProperty("serverDescription", ""),
                NatTraversalConfig.fromProperties(props),
                Boolean.parseBoolean(props.getProperty("ipv6Sources", "false").trim()),
                Boolean.parseBoolean(props.getProperty("obfuscatedFirewallCheck", "true").trim()),
                props.getProperty("welcomeMessage", ""),
                props.getProperty("loginMessage", ""),
                Integer.parseInt(props.getProperty("sourceCountMaxAgeDays",
                        String.valueOf(DEFAULT_SOURCE_COUNT_MAX_AGE_DAYS)).trim()),
                props.getProperty("bannedHashPrefixes", org.jemule.core.HashPrefixFilter.DEFAULT),
                props.getProperty("bannedClientNicks", ""),
                Boolean.parseBoolean(props.getProperty("banClientsPublishingBannedHashes", "true").trim()),
                props.getProperty("geoIpUrl", DEFAULT_GEO_IP_URL)
        );
    }
}
