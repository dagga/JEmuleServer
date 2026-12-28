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

import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * One editable {@code server.properties} parameter: its type, validation range and the scope of its application
 * while the server keeps running.
 */
public enum ConfigParameter {

    SERVER_NAME("serverName", Type.STRING, Scope.HOT, 0, 0,
            "Server name shown in the clients' server list (empty = default name; new logins and server list refreshes)"),
    SERVER_DESCRIPTION("serverDescription", Type.STRING, Scope.HOT, 0, 0,
            "Server description shown in the clients' server list (empty = default description)"),
    WELCOME_MESSAGE("welcomeMessage", Type.STRING, Scope.HOT, 0, 0,
            "Welcome message shown in the client's server info at login, one or more lines (empty = default; {version}, {id}; \\n also starts a new line)"),
    LOGIN_MESSAGE("loginMessage", Type.STRING, Scope.HOT, 0, 0,
            "Further message sent at login after the welcome message, e.g. rules, one or more lines (empty = none; {version}, {id}; \\n also starts a new line)"),
    PORT("port", Type.INTEGER, Scope.RESTART, 1, 65535, "TCP/UDP port to listen on"),
    MAX_PACKET_SIZE("maxPacketSize", Type.INTEGER, Scope.HOT, 512, 64 * 1024 * 1024,
            "Maximum incoming packet size in bytes"),
    MAX_SEARCH_RESULTS("maxSearchResults", Type.INTEGER, Scope.HOT, 1, 100_000,
            "Maximum search results returned per request"),
    REMOTE_SEARCH_CACHE_MINUTES("remoteSearchCacheMinutes", Type.INTEGER, Scope.HOT, 0, 1440,
            "Minutes the results of a Kad or eD2K server search are reused for the same search (0 = disabled)"),
    INDEX_REFRESH_SECONDS("indexRefreshSeconds", Type.INTEGER, Scope.HOT, 1, ServerConfig.MAX_INDEX_REFRESH_SECONDS,
            "Seconds between two refreshes of the file index: new files and source counts reach the searches at most that late"),
    FLOOD_MAX_REQUESTS_PER_SECOND("floodMaxRequestsPerSecond", Type.INTEGER, Scope.HOT, 1, 1_000_000,
            "Flood protection: requests per second allowed per IP, except for the relays of relayClients"),
    MAX_USERS("maxUsers", Type.INTEGER, Scope.HOT, 1, 1_000_000_000, "Maximum concurrent users"),
    MAX_FILES("maxFiles", Type.INTEGER, Scope.HOT, 1, 2_000_000_000, "Maximum indexed files"),
    MAX_FILES_PER_USER("maxFilesPerUser", Type.INTEGER, Scope.HOT, 1, 10_000_000,
            "Files a single user can publish"),
    MAX_SOURCES_PER_FILE("maxSourcesPerFile", Type.INTEGER, Scope.HOT, 1, 10_000,
            "Sources returned per file request"),
    FILE_RETENTION_DAYS("fileRetentionDays", Type.INTEGER, Scope.HOT, 0, ServerConfig.MAX_FILE_RETENTION_DAYS,
            "Days a file nobody published nor found is kept before the daily purge removes it (0 = never purged)"),
    SOURCE_COUNT_MAX_AGE_DAYS("sourceCountMaxAgeDays", Type.INTEGER, Scope.HOT, 0, ServerConfig.MAX_FILE_RETENTION_DAYS,
            "Days the source count reported by Kad or another server is kept when nobody reports it again: the daily purge then resets it to 0 (0 = kept)"),
    BANNED_CLIENT_NICKS("bannedClientNicks", Type.STRING, Scope.HOT, 0, 0,
            "Login nicknames refused, comma-separated, each compared whole without case (empty = none), e.g. https://emule-qt.org"),
    BAN_CLIENTS_PUBLISHING_BANNED_HASHES("banClientsPublishingBannedHashes", Type.BOOLEAN, Scope.HOT, 0, 0,
            "Disconnect a client publishing a file of a banned hash prefix and refuse its IP for 24 hours (off = the file is only skipped)"),
    BANNED_HASH_PREFIXES("bannedHashPrefixes", Type.STRING, Scope.HOT, 0, 0,
            "Hash prefixes (hexadecimal, comma-separated, 6 digits at least) of files made up by gateways: refused by every channel and left out of the results (empty = none)"),
    DATABASE_PATH("databasePath", Type.STRING, Scope.RESTART, 0, 0,
            "H2 database path (with MySQL: the H2 database imported at the first start)"),
    DATABASE_TYPE("databaseType", Type.STRING, Scope.RESTART, 0, 0, "Database: h2 (file at databasePath) or mysql"),
    DATABASE_URL("databaseUrl", Type.STRING, Scope.RESTART, 0, 0,
            "MySQL JDBC URL, jdbc:mysql://host:3306/database (databaseType=mysql)"),
    DATABASE_USER("databaseUser", Type.STRING, Scope.RESTART, 0, 0,
            "MySQL user (the password is only read from server.properties or JEMULE_DATABASE_PASSWORD)"),
    DATABASE_IMPORT_FROM_H2("databaseImportFromH2", Type.BOOLEAN, Scope.RESTART, 0, 0,
            "MySQL: copy the H2 database at databasePath into an empty MySQL database at the first start"),
    IP_FILTER_PATH("ipFilterPath", Type.STRING, Scope.HOT, 0, 0,
            "IP filter file path (empty disables the filter and its updates)"),
    FAKE_FILE_DETECTION_ENABLED("fakeFileDetectionEnabled", Type.BOOLEAN, Scope.HOT, 0, 0,
            "Fake file detection heuristics"),
    CB_FAILURE_RATE_THRESHOLD("cbFailureRateThreshold", Type.FLOAT, Scope.RESTART, 0, 100,
            "Circuit breaker failure rate threshold (%)"),
    CB_MINIMUM_NUMBER_OF_CALLS("cbMinimumNumberOfCalls", Type.INTEGER, Scope.RESTART, 1, 1_000_000,
            "Circuit breaker: minimum calls before the rate is evaluated"),
    CB_WAIT_DURATION_IN_SECONDS("cbWaitDurationInSeconds", Type.INTEGER, Scope.RESTART, 1, 86_400,
            "Circuit breaker: seconds the breaker stays open"),
    TCP_KEEP_ALIVE_TIMEOUT_IN_SECONDS("tcpKeepAliveTimeoutInSeconds", Type.INTEGER, Scope.HOT, 0, 86_400,
            "Disconnect after this many seconds without data (0 = never)"),
    HEARTBEAT_INTERVAL_SECONDS("heartbeatIntervalSeconds", Type.INTEGER, Scope.HOT, 0, 86_400,
            "Server status heartbeat interval in seconds (0 = disabled)"),
    PUBLIC_IP("publicIp", Type.STRING, Scope.RESTART, 0, 0, "Public IPv4 address (empty = auto-detect)"),
    LOW_ID_CHECK_TIMEOUT_SECONDS("lowIdCheckTimeoutSeconds", Type.INTEGER, Scope.HOT, 0, 300,
            "HighID test timeout in seconds (0 = every client gets LowID)"),
    IPV6_SOURCES("ipv6Sources", Type.BOOLEAN, Scope.HOT, 0, 0,
            "Publish the IPv6 address a LowID client proved reachable as a source, to clients reading IPv6 sources (new logins; off without IPv6 in the JVM)"),
    OBFUSCATED_FIREWALL_CHECK("obfuscatedFirewallCheck", Type.BOOLEAN, Scope.HOT, 0, 0,
            "HighID test and IPv6 dial-back obfuscated first for clients announcing the crypt layer (off = plain only)"),
    CHILD_ABUSE_KEYWORDS_PATH("childAbuseKeywordsPath", Type.STRING, Scope.HOT, 0, 0,
            "Child abuse keyword file (empty = embedded list)"),
    ADMIN_PORT("adminPort", Type.INTEGER, Scope.ADMIN, 0, 65535, "Admin console TCP port (0 = disabled)"),
    ADMIN_WEB_PORT("adminWebPort", Type.INTEGER, Scope.ADMIN, 0, 65535,
            "Web admin panel HTTP port (0 = disabled)"),
    ADMIN_BIND_ADDRESS("adminBindAddress", Type.STRING, Scope.ADMIN, 0, 0, "Admin interfaces bind address"),
    ADMIN_ALLOWED_IPS("adminAllowedIps", Type.STRING, Scope.ADMIN, 0, 0, "Admin allowed IPs / CIDR blocks"),
    ADMIN_ALLOWED_MACS("adminAllowedMacs", Type.STRING, Scope.ADMIN, 0, 0, "Admin allowed MAC addresses"),
    GEO_IP_URL("geoIpUrl", Type.STRING, Scope.RESTART, 0, 0,
            "Country database of IP addresses shown by the web panel ({month} = yyyy-MM, empty = no country)"),
    SERVER_PEERS("serverPeers", Type.STRING, Scope.RESTART, 0, 0, "eD2K server seeds (host:port,...)"),
    SERVER_MET_URL("serverMetUrl", Type.STRING, Scope.RESTART, 0, 0, "HTTPS server.met source (empty = disabled)"),
    KAD_ENABLED("kadEnabled", Type.BOOLEAN, Scope.RESTART, 0, 0, "Embedded Kademlia node"),
    KAD_PORT("kadPort", Type.INTEGER, Scope.RESTART, 0, 65535, "Kad UDP port (0 = TCP port + 11)"),
    KAD_BOOTSTRAP_FROM_CLIENTS("kadBootstrapFromClients", Type.BOOLEAN, Scope.RESTART, 0, 0,
            "Bootstrap Kad from connected HighID clients"),
    KAD_MAX_ROUTING_CONTACTS("kadMaxRoutingContacts", Type.INTEGER, Scope.RESTART, 1, 100_000,
            "Kad routing table contact limit"),
    KAD_FORK_SEARCH_ENABLED("kadForkSearchEnabled", Type.BOOLEAN, Scope.RESTART, 0, 0,
            "Fork client searches to the Kad network"),
    KAD_SEARCH_TIMEOUT_SECONDS("kadSearchTimeoutSeconds", Type.INTEGER, Scope.RESTART, 1, 300,
            "Kad search timeout in seconds"),
    KAD_AUTO_INGEST_TO_H2("kadAutoIngestToH2", Type.BOOLEAN, Scope.RESTART, 0, 0,
            "Ingest Kad files into the H2 database"),
    KAD_MIN_SOURCES_FOR_INGEST("kadMinSourcesForIngest", Type.INTEGER, Scope.RESTART, 0, 10_000,
            "Minimum sources required to ingest a Kad file"),
    KAD_NODES_URLS("kadNodesUrls", Type.STRING, Scope.RESTART, 0, 0,
            "nodes.dat sources used to bootstrap Kad (comma-separated, empty = disabled)"),
    KAD_FORK_GLOBAL_SEARCHES("kadForkGlobalSearches", Type.BOOLEAN, Scope.RESTART, 0, 0,
            "Search the UDP global searches of other servers' clients on Kad to populate the database"),
    KAD_WORD_SEARCH_MIN_BYTES("kadWordSearchMinBytes", Type.INTEGER, Scope.RESTART, KadConfig.MIN_WORD_SEARCH_BYTES,
            KadConfig.MAX_WORD_SEARCH_MIN_BYTES,
            "UTF-8 bytes a word of a multi-word search needs to be searched alone on Kad in the background"
                    + " (3 = Kad's own rule)"),
    OFFER_FILES_V1_ENABLED("offerFilesV1Enabled", Type.BOOLEAN, Scope.HOT, 0, 0,
            "Answer clients asking for OFFERFILES v1 at login and hold them to its pace (new logins)"),
    OFFER_FILES_BATCH_MAX("offerFilesBatchMax", Type.INTEGER, Scope.HOT, 1, 100_000,
            "OFFERFILES v1: most files in one OP_OFFERFILES (new logins)"),
    OFFER_FILES_MIN_INTERVAL_MS("offerFilesMinIntervalMs", Type.INTEGER, Scope.HOT, 1, 3_600_000,
            "OFFERFILES v1: least time in milliseconds between two full batches (new logins)"),
    OFFER_FILES_GLOBAL_RECORDS_PER_SEC("offerFilesGlobalRecordsPerSec", Type.INTEGER, Scope.HOT, 0, 10_000_000,
            "OFFERFILES v1: files per second accepted from all v1 clients together (0 = no ceiling)"),
    KAD_SOURCE_SEARCH_ENABLED("kadSourceSearchEnabled", Type.BOOLEAN, Scope.HOT, 0, 0,
            "Search Kad for the sources of a file a client asks for, when the server knows few"),
    KAD_SOURCE_SEARCH_MIN_LOCAL("kadSourceSearchMinLocal", Type.INTEGER, Scope.HOT, 1, 255,
            "Kad source search: below this number of local sources, Kad is asked"),
    KAD_SOURCE_SEARCHES_PER_MINUTE("kadSourceSearchesPerMinute", Type.INTEGER, Scope.HOT, 1, 600,
            "Source search: new searches per minute for all clients at most (adaptive quota)"),
    SERVER_INDEX_UPDATE_ENABLED("serverIndexUpdateEnabled", Type.BOOLEAN, Scope.HOT, 0, 0,
            "Index update from the eD2K index peers"),
    SERVER_INDEX_UPDATE_MAX_PER_HOUR("serverIndexUpdateMaxPerHour", Type.INTEGER, Scope.HOT, 1, 120,
            "Index update: searches per server and per hour at most"),
    SERVER_INDEX_UPDATE_MAX_PER_DAY("serverIndexUpdateMaxPerDay", Type.INTEGER, Scope.HOT, 1, 2000,
            "Index update: searches per server and per day at most"),
    SERVER_INDEX_UPDATE_MIN_SOURCES("serverIndexUpdateMinSources", Type.INTEGER, Scope.HOT, 1, 1000,
            "Index update: sources a file needs to be indexed"),
    RELAY_SERVER("relayServer", Type.STRING, Scope.HOT, 0, 0,
            "Relay mode: eD2K server (host:port) whose index is used (searches and sources) and fed with the files found"),
    RELAY_FEED_PORT("relayFeedPort", Type.INTEGER, Scope.HOT, 0, 65535,
            "Relay mode: admin panel HTTP port of the relay server, receiving the files found (0 = no feed)"),
    RELAY_CLIENTS("relayClients", Type.STRING, Scope.HOT, 0, 0,
            "Relay servers (host names, IPs / CIDR blocks) allowed to feed this index through /api/relay/files (relayToken); their relay sessions get a LowID without a HighID test"),
    NAT_CALLBACK("natCallback", Type.BOOLEAN, Scope.HOT, 0, 0,
            "Lugdunum NAT callback between two LowID clients of this server (opt-in clients, new logins)"),
    NAT_CALLBACK_TOKEN("natCallbackToken", Type.BOOLEAN, Scope.HOT, 0, 0,
            "NAT callback: session token in OP_SERVERIDENT, so a 0x9F proven with it counts from any address (new logins, needs natCallback)"),
    NAT_HOLE_PUNCH("natHolePunch", Type.BOOLEAN, Scope.HOT, 0, 0,
            "ed2k-server LowID hole punch (0x60 / 0x61 / 0x62) and its hole-punch extension between two LowID clients of this server (new logins, needs natCallback)"),
    NAT_CALLBACK_CROSS_SERVER("natCallbackCrossServer", Type.BOOLEAN, Scope.HOT, 0, 0,
            "NAT callback for clients of other servers (0xA6 with requester ID 0, UDP flag 0x100000); needs natCallback"),
    PUBLIC_IPV6("publicIpv6", Type.STRING, Scope.HOT, 0, 0,
            "Public IPv6 address of this server, the one it sends from: announces the LowID hole punch over IPv6 (empty = off; new logins, needs natCallback, natCallbackToken and natHolePunch)");

    /** Value type of a parameter, with its parsing and formatting rules. */
    public enum Type {
        INTEGER, FLOAT, BOOLEAN, STRING
    }

    /** When a changed value starts to have an effect on the running server. */
    public enum Scope {
        /** Applied as soon as it is saved or reloaded. */
        HOT("hot", "Applied immediately"),
        /** The admin interfaces are rebuilt while the server keeps running. */
        ADMIN("admin", "Applied to admin interfaces"),
        /** Written to the configuration file and applied at the next restart. */
        RESTART("restart", "Applied after restart");

        private final String id;
        private final String label;

        Scope(String id, String label) {
            this.id = id;
            this.label = label;
        }

        public String id() {
            return id;
        }

        public String label() {
            return label;
        }
    }

    private static final List<ConfigParameter> VALUES = List.of(values());

    private final String key;
    private final Type type;
    private final Scope scope;
    private final double min;
    private final double max;
    private final String description;

    ConfigParameter(String key, Type type, Scope scope, double min, double max, String description) {
        this.key = key;
        this.type = type;
        this.scope = scope;
        this.min = min;
        this.max = max;
        this.description = description;
    }

    public String key() {
        return key;
    }

    public Type type() {
        return type;
    }

    public Scope scope() {
        return scope;
    }

    public String description() {
        return description;
    }

    /** True for a text that may span several lines: the web panel edits it in a multi-line text area. */
    public boolean multiline() {
        return this == WELCOME_MESSAGE || this == LOGIN_MESSAGE;
    }

    /** The group of settings the web panel shows a parameter in, one entry of its Settings menu each. */
    public enum Category {
        SERVER("server", "Server"),
        CLIENTS("clients", "Clients & network"),
        NAT("nat", "NAT traversal"),
        FILES("files", "Files & index"),
        SEARCHES("searches", "Searches"),
        PROTECTION("protection", "Protection"),
        KAD("kad", "Kad"),
        SERVERS("servers", "Other servers & relay"),
        DATABASE("database", "Database"),
        ADMIN("admin", "Administration");

        private final String id;
        private final String label;

        Category(String id, String label) {
            this.id = id;
            this.label = label;
        }

        public String id() {
            return id;
        }

        public String label() {
            return label;
        }
    }

    /** The group of settings of this parameter: a switch without default, so that a new parameter must get one. */
    public Category category() {
        return switch (this) {
            case SERVER_NAME, SERVER_DESCRIPTION, WELCOME_MESSAGE, LOGIN_MESSAGE -> Category.SERVER;
            case PORT, PUBLIC_IP, MAX_USERS, MAX_PACKET_SIZE, FLOOD_MAX_REQUESTS_PER_SECOND,
                 TCP_KEEP_ALIVE_TIMEOUT_IN_SECONDS, HEARTBEAT_INTERVAL_SECONDS, LOW_ID_CHECK_TIMEOUT_SECONDS,
                 OBFUSCATED_FIREWALL_CHECK, IPV6_SOURCES -> Category.CLIENTS;
            case NAT_CALLBACK, NAT_CALLBACK_TOKEN, NAT_HOLE_PUNCH, NAT_CALLBACK_CROSS_SERVER,
                 PUBLIC_IPV6 -> Category.NAT;
            case MAX_FILES, MAX_FILES_PER_USER, MAX_SOURCES_PER_FILE, FILE_RETENTION_DAYS, SOURCE_COUNT_MAX_AGE_DAYS,
                 INDEX_REFRESH_SECONDS, OFFER_FILES_V1_ENABLED, OFFER_FILES_BATCH_MAX, OFFER_FILES_MIN_INTERVAL_MS,
                 OFFER_FILES_GLOBAL_RECORDS_PER_SEC -> Category.FILES;
            case MAX_SEARCH_RESULTS, REMOTE_SEARCH_CACHE_MINUTES -> Category.SEARCHES;
            case IP_FILTER_PATH, FAKE_FILE_DETECTION_ENABLED, CHILD_ABUSE_KEYWORDS_PATH, BANNED_HASH_PREFIXES,
                 BANNED_CLIENT_NICKS, BAN_CLIENTS_PUBLISHING_BANNED_HASHES -> Category.PROTECTION;
            case KAD_ENABLED, KAD_PORT, KAD_BOOTSTRAP_FROM_CLIENTS, KAD_MAX_ROUTING_CONTACTS, KAD_FORK_SEARCH_ENABLED,
                 KAD_SEARCH_TIMEOUT_SECONDS, KAD_AUTO_INGEST_TO_H2, KAD_MIN_SOURCES_FOR_INGEST, KAD_NODES_URLS,
                 KAD_FORK_GLOBAL_SEARCHES, KAD_WORD_SEARCH_MIN_BYTES, KAD_SOURCE_SEARCH_ENABLED, KAD_SOURCE_SEARCH_MIN_LOCAL,
                 KAD_SOURCE_SEARCHES_PER_MINUTE -> Category.KAD;
            case SERVER_PEERS, SERVER_MET_URL, SERVER_INDEX_UPDATE_ENABLED, SERVER_INDEX_UPDATE_MAX_PER_HOUR,
                 SERVER_INDEX_UPDATE_MAX_PER_DAY, SERVER_INDEX_UPDATE_MIN_SOURCES, RELAY_SERVER, RELAY_FEED_PORT,
                 RELAY_CLIENTS -> Category.SERVERS;
            case DATABASE_PATH, DATABASE_TYPE, DATABASE_URL, DATABASE_USER, DATABASE_IMPORT_FROM_H2,
                 CB_FAILURE_RATE_THRESHOLD, CB_MINIMUM_NUMBER_OF_CALLS, CB_WAIT_DURATION_IN_SECONDS -> Category.DATABASE;
            case ADMIN_PORT, ADMIN_WEB_PORT, ADMIN_BIND_ADDRESS, ADMIN_ALLOWED_IPS, ADMIN_ALLOWED_MACS,
                 GEO_IP_URL -> Category.ADMIN;
        };
    }

    public double min() {
        return min;
    }

    public double max() {
        return max;
    }

    public static List<ConfigParameter> ordered() {
        return VALUES;
    }

    /** The parameter with that key, or null when the key is not part of the configuration. */
    public static ConfigParameter byKey(String key) {
        if (key == null) return null;
        String wanted = key.trim().toLowerCase(Locale.ROOT);
        for (ConfigParameter parameter : VALUES) {
            if (parameter.key.toLowerCase(Locale.ROOT).equals(wanted)) return parameter;
        }
        return null;
    }

    /**
     * Validates one raw value.
     *
     * @throws IllegalArgumentException when the value is not valid for this parameter
     */
    public void validate(String raw) {
        if (raw == null) throw new IllegalArgumentException(key + " is missing a value");
        String value = raw.trim();
        switch (type) {
            case INTEGER -> {
                long number;
                try {
                    number = Long.parseLong(value);
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException(key + " must be an integer, got '" + value + "'");
                }
                if (number < (long) min || number > (long) max) {
                    throw new IllegalArgumentException(key + " must be between " + (long) min + " and "
                            + (long) max + ", got " + number);
                }
            }
            case FLOAT -> {
                float number;
                try {
                    number = Float.parseFloat(value);
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException(key + " must be a number, got '" + value + "'");
                }
                if (!Float.isFinite(number) || number < min || number > max) {
                    throw new IllegalArgumentException(key + " must be between " + min + " and " + max
                            + ", got " + value);
                }
            }
            case BOOLEAN -> {
                if (!value.equalsIgnoreCase("true") && !value.equalsIgnoreCase("false")) {
                    throw new IllegalArgumentException(key + " must be true or false, got '" + value + "'");
                }
            }
            case STRING -> {
            }
        }
        validateFormat(value);
    }

    /**
     * Longest server name or description in UTF-8 bytes: OP_EMULEINFOACK gives the length of the name in a single
     * byte.
     */
    public static final int MAX_SERVER_TEXT_BYTES = 255;

    /** Longest welcome or login message in UTF-8 bytes, placeholders included: well below OP_SERVERMESSAGE's u16. */
    public static final int MAX_SERVER_MESSAGE_BYTES = 2048;

    /** Additional format checks for the string parameters whose content is parsed by the server. */
    private void validateFormat(String value) {
        switch (key) {
            case "serverName", "serverDescription" -> {
                if (value.chars().anyMatch(Character::isISOControl)) {
                    throw new IllegalArgumentException(key + " must not contain control characters");
                }
                int bytes = value.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
                if (bytes > MAX_SERVER_TEXT_BYTES) {
                    throw new IllegalArgumentException(key + " must be at most " + MAX_SERVER_TEXT_BYTES
                            + " bytes in UTF-8, got " + bytes);
                }
            }
            case "welcomeMessage", "loginMessage" -> {
                if (value.chars().anyMatch(c -> Character.isISOControl(c) && c != '\n' && c != '\r')) {
                    throw new IllegalArgumentException(key + " must not contain control characters");
                }
                int bytes = value.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
                if (bytes > MAX_SERVER_MESSAGE_BYTES) {
                    throw new IllegalArgumentException(key + " must be at most " + MAX_SERVER_MESSAGE_BYTES
                            + " bytes in UTF-8, got " + bytes);
                }
                // eMule reads a line starting with "server version" as the server's version (CServerSocket)
                for (String line : value.split("\\\\n|\\r?\\n")) {
                    if (line.strip().toLowerCase(java.util.Locale.ROOT).startsWith("server version")) {
                        throw new IllegalArgumentException(key + " must not have a line starting with 'server version'");
                    }
                }
            }
            case "adminAllowedIps" -> {
                for (String token : splitList(value)) {
                    if (token.equals("*") || token.equalsIgnoreCase("all")) continue;
                    if (token.contains("/")) {
                        String[] parts = token.split("/", 2);
                        parseAddress(parts[0]);
                        int prefix;
                        try {
                            prefix = Integer.parseInt(parts[1]);
                        } catch (NumberFormatException e) {
                            throw new IllegalArgumentException("Invalid CIDR block in adminAllowedIps: " + token);
                        }
                        if (prefix < 0 || prefix > 128) {
                            throw new IllegalArgumentException(
                                    "CIDR prefix must be between 0 and 128 in adminAllowedIps: " + token);
                        }
                    } else {
                        parseAddress(token);
                    }
                }
            }
            case "databaseType" -> DatabaseConfig.parseType(value);
            case "bannedHashPrefixes" -> org.jemule.core.HashPrefixFilter.parse(value);
            case "geoIpUrl" -> {
                if (!value.isBlank()) {
                    String url = value.strip().replace("{month}", "2000-01");
                    if (!(url.startsWith("https://") || url.startsWith("http://"))) {
                        throw new IllegalArgumentException(key + " must be an http(s) URL or empty");
                    }
                    java.net.URI.create(url); // throws when malformed
                }
            }
            case "publicIpv6" -> {
                if (!value.isBlank() && NatTraversalConfig.parsePublicIpv6(value) == null) {
                    throw new IllegalArgumentException(key + " must be a global unicast IPv6 address (2000::/3), without"
                            + " brackets nor prefix length, or empty, got '" + value + "'");
                }
            }
            case "bannedClientNicks" -> {
                if (value.chars().anyMatch(Character::isISOControl)) {
                    throw new IllegalArgumentException(key + " must not contain control characters");
                }
            }
            case "adminAllowedMacs" -> {
                for (String token : splitList(value)) {
                    String normalized = org.jemule.security.AdminAccessFilter.normalizeMac(token);
                    if (normalized == null) {
                        throw new IllegalArgumentException("Invalid MAC address in adminAllowedMacs: " + token);
                    }
                }
            }
            default -> {
            }
        }
    }

    private static void parseAddress(String value) {
        try {
            java.net.InetAddress.getByName(value);
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid IP address '" + value + "'");
        }
    }

    private static List<String> splitList(String value) {
        return Arrays.stream(value.split("[,;\\s]+")).map(String::trim).filter(s -> !s.isEmpty()).toList();
    }

    /** Canonical form written back to the configuration file. */
    public String normalize(String raw) {
        String value = raw == null ? "" : raw.trim();
        return switch (type) {
            case INTEGER -> String.valueOf(Long.parseLong(value));
            case FLOAT -> String.valueOf(Float.parseFloat(value));
            case BOOLEAN -> String.valueOf(Boolean.parseBoolean(value));
            case STRING -> value;
        };
    }

    /** True when both raw values represent the same value for this parameter. */
    public boolean sameValue(String first, String second) {
        if (first == null || second == null) return first == second;
        try {
            return normalize(first).equals(normalize(second));
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** The value encoded as a JSON number, boolean or string for the admin API. */
    public Object jsonValue(String raw) {
        if (raw == null) return "";
        return switch (type) {
            case INTEGER -> (Object) Long.parseLong(raw.trim());
            case FLOAT -> (Object) Float.parseFloat(raw.trim());
            case BOOLEAN -> (Object) Boolean.parseBoolean(raw.trim());
            case STRING -> raw;
        };
    }
}
