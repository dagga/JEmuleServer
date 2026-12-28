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
import org.jemule.core.FileSource;
import org.jemule.core.ServerThreads;
import org.jemule.network.handler.HandlerUtils;
import org.jemule.protocol.Tag;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import java.util.zip.GZIPOutputStream;

/**
 * Relay mode: sends the files this server finds (Kad, other eD2K servers, its clients' OP_OFFERFILES) to the server it
 * relays to, whose index it uses. They wait in a bounded queue and leave by batches, posted to
 * {@code http://<relay server>:<relayFeedPort>/api/relay/files} with the shared {@code relayToken}. While the relay
 * server cannot be reached, the queue keeps the newest {@link #CAPACITY} files and the oldest are lost.
 * <p>
 * Body: gzip of {@code <count 4>(<hash 16><ID 4><port 2><tags>)[count]}, the OP_SEARCHRESULT format, with ID and
 * port 0: the files, never their sources. FT_SOURCES is the real source count, 0 included, and {@link #ORIGIN_TAG}
 * the channel that found the file, so that the relay server applies its own thresholds by channel
 * ({@link RelayFeedReceiver}, #84). A relay server older than 1.7.2 ignores the tag and drops the files without a
 * source, as it drops them in any search result.
 */
public final class RelayFeed implements FileIndex.RelayFeed, AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(RelayFeed.class);
    public static final String PATH = "/api/relay/files";
    /** Files waiting at most; beyond, the oldest are dropped. */
    static final int CAPACITY = 200_000;
    /** Files per post. */
    static final int BATCH = 2_000;
    /** Largest file of a post: a full batch stays under {@link RelayFeedReceiver#MAX_FILES_BYTES}. */
    static final int MAX_FILE_BYTES = 16 * 1024;
    /** Longest value of a media tag posted (characters of a text, bytes otherwise); the file goes without the others. */
    static final int MAX_TAG_LENGTH = 512;
    /** Longest time a file waits for a batch to fill. */
    static final long FLUSH_MILLIS = 2_000;
    /** Time without a post after a failed one. */
    static final long RETRY_AFTER = 30_000;
    private static final long DAY_MILLIS = 86_400_000;
    /** Slots of the cache of the files already queued (lossy: two files may share a slot). */
    static final int RECENT_SLOTS = 1 << 19;
    /** Integer tag with the code of the channel that found the file ({@link #originCode}). */
    public static final String ORIGIN_TAG = "jemuleOrigin";

    /** A file waiting for the relay server, with the channel that found it. */
    record Queued(FileMetadata file, FileSource origin) {
    }

    /** Posts a batch; returns the HTTP status (a fake one in the tests). */
    interface Transport {
        int post(URI target, String token, byte[] body) throws IOException;
    }

    /** Outcome of {@link #flushOnce()}. */
    enum Flush { IDLE, SENT, MORE, FAILED, WAITING }

    private final BooleanSupplier relayMode;
    private final Supplier<URI> target;
    private final Supplier<String> token;
    private final Transport transport;
    private final LongSupplier clock;
    private final int capacity;
    private final Object lock = new Object();
    private final ArrayDeque<Queued> queue = new ArrayDeque<>();
    /**
     * Fingerprint and highest source count of the files queued today: a file is sent again when its count rose, and once
     * a day: the relay server learns the counts that went down, and gets back the files it refused, reset or purged.
     */
    private final long[] recentKeys = new long[RECENT_SLOTS];
    private final int[] recentCounts = new int[RECENT_SLOTS];
    /** The day (UTC) of {@link #recentKeys}. */
    private long recentDay;
    private volatile boolean running = true;
    private volatile long retryAt;
    private volatile String lastError = "";
    private volatile long lastSentAt;
    private Thread thread;

    private long offered;
    private long skipped;
    private long dropped;
    private long sent;
    private long batches;
    private long failures;

    /**
     * @param relayMode whether this server is in relay mode: the index then hands every file it gets to this feed
     * @param target    where to post the files, null when there is no feed (no relay server, port 0, no token)
     * @param token     the shared secret
     */
    RelayFeed(BooleanSupplier relayMode, Supplier<URI> target, Supplier<String> token) {
        this(relayMode, target, token, httpTransport(), System::currentTimeMillis, CAPACITY);
    }

    RelayFeed(BooleanSupplier relayMode, Supplier<URI> target, Supplier<String> token, Transport transport,
              LongSupplier clock, int capacity) {
        this.capacity = capacity;
        this.relayMode = relayMode;
        this.target = target;
        this.token = token;
        this.transport = transport;
        this.clock = clock;
    }

    /** The relay server's feed address, or null without a relay server, a port or a token. */
    static URI target(String relayServer, int port, String token) {
        return uri(relayServer, port, token, PATH);
    }

    /** {@code path} on the relay server's admin panel, or null without a relay server, a port or a token. */
    static URI uri(String relayServer, int port, String token, String path) {
        if (relayServer == null || relayServer.isBlank() || port <= 0 || token == null || token.isEmpty()) return null;
        int colon = relayServer.lastIndexOf(':');
        String host = colon > 0 ? relayServer.substring(0, colon).trim() : relayServer.trim();
        try {
            return new URI("http", null, host, port, path, null, null);
        } catch (java.net.URISyntaxException e) {
            return null;
        }
    }

    /** Starts the thread posting the batches. */
    synchronized void start() {
        if (thread != null) return;
        thread = ServerThreads.factory(ServerThreads.Tier.INGESTION, "relay-feed").newThread(this::run);
        thread.start();
    }

    @Override
    public boolean relayMode() {
        return running && relayMode.getAsBoolean();
    }

    /** Queues a file of an unknown channel. */
    void offer(FileMetadata file) {
        offer(file, FileSource.UNKNOWN);
    }

    /** Queues a file found by {@code origin} for the relay server, unless it was queued today with as many sources. */
    @Override
    public void offer(FileMetadata file, FileSource origin) {
        if (file == null || file.hash() == null || target.get() == null) return;
        int count = file.sourceCount();
        long key = fingerprint(file.hash());
        int slot = (int) (key ^ (key >>> 32)) & (RECENT_SLOTS - 1);
        boolean wake;
        synchronized (lock) {
            offered++;
            long day = Math.floorDiv(clock.getAsLong(), DAY_MILLIS);
            if (day != recentDay) {
                recentDay = day;
                Arrays.fill(recentKeys, 0);
            }
            if (recentKeys[slot] == key && recentCounts[slot] >= count) {
                skipped++;
                return;
            }
            recentKeys[slot] = key;
            recentCounts[slot] = count;
            queue.addLast(new Queued(file, origin == null ? FileSource.UNKNOWN : origin));
            while (queue.size() > capacity) {
                queue.pollFirst();
                dropped++;
            }
            wake = queue.size() >= BATCH;
            if (wake) lock.notifyAll();
        }
    }

    /** A 64-bit fingerprint of a hash, whatever its case. */
    static long fingerprint(String hash) {
        long h = 0xcbf29ce484222325L;
        for (int i = 0; i < hash.length(); i++) {
            h ^= Character.toUpperCase(hash.charAt(i));
            h *= 0x100000001b3L;
        }
        return h == 0 ? 1 : h;
    }

    private void run() {
        while (running) {
            try {
                synchronized (lock) {
                    if (running && queue.size() < BATCH) lock.wait(FLUSH_MILLIS);
                }
                while (running && flushOnce() == Flush.MORE) {
                    // a full batch left: the next one may be full too
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } catch (RuntimeException e) {
                log.error("Relay feed failed: {}", e.getMessage(), e);
            }
        }
    }

    /** Posts one batch of the queue, if any and if the last failure is old enough. */
    Flush flushOnce() {
        long now = clock.getAsLong();
        if (now < retryAt) return Flush.WAITING;
        URI uri = target.get();
        String secret = token.get();
        if (uri == null || secret == null || secret.isEmpty()) return Flush.IDLE;
        List<Queued> batch = new ArrayList<>();
        synchronized (lock) {
            while (batch.size() < BATCH && !queue.isEmpty()) batch.add(queue.pollFirst());
        }
        if (batch.isEmpty()) return Flush.IDLE;
        String error;
        try {
            int status = transport.post(uri, secret, gzip(encode(batch)));
            if (status == 200) {
                synchronized (lock) {
                    sent += batch.size();
                    batches++;
                }
                lastSentAt = now;
                if (!lastError.isEmpty()) {
                    log.info("Relay feed: {} reachable again", uri);
                    lastError = "";
                }
                return batch.size() == BATCH ? Flush.MORE : Flush.SENT;
            }
            error = "HTTP " + status;
            if (status == 400 || status == 413) {
                // Malformed or too large for the relay server: the same bytes would be refused again, and nothing
                // else would leave the queue
                log.warn("Relay feed: {} cannot read a batch of {} files ({}), dropped", uri, batch.size(), error);
                lastError = error;
                synchronized (lock) {
                    failures++;
                    dropped += batch.size();
                }
                return Flush.FAILED;
            }
        } catch (IOException e) {
            error = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
        }
        requeue(batch);
        retryAt = now + RETRY_AFTER;
        if (!error.equals(lastError)) {
            log.warn("Relay feed: {} refused {} files ({}); retried in {} s", uri, batch.size(), error, RETRY_AFTER / 1000);
        }
        lastError = error;
        synchronized (lock) {
            failures++;
        }
        return Flush.FAILED;
    }

    /** A failed batch goes back to the head of the queue, before the files queued since. */
    private void requeue(List<Queued> batch) {
        synchronized (lock) {
            for (int i = batch.size() - 1; i >= 0; i--) queue.addFirst(batch.get(i));
            while (queue.size() > capacity) {
                queue.pollFirst();
                dropped++;
            }
        }
    }

    /**
     * {@code <count 4>(<hash 16><ID 4><port 2><tags>)[count]}, without the files the relay server could not read: one of
     * them would have the whole batch refused.
     */
    static byte[] encode(List<Queued> files) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(4 + files.size() * 96);
        out.writeBytes(new byte[4]);
        int count = 0;
        ByteBuffer item = ByteBuffer.allocate(MAX_FILE_BYTES).order(ByteOrder.LITTLE_ENDIAN);
        for (Queued queued : files) {
            if (!write(item, queued)) {
                log.debug("Relay feed: file {} left out, its tags cannot be sent", queued.file().hash());
                continue;
            }
            out.write(item.array(), 4, item.position() - 4);
            count++;
        }
        byte[] body = out.toByteArray();
        ByteBuffer.wrap(body).order(ByteOrder.LITTLE_ENDIAN).putInt(count);
        return body;
    }

    /** Writes a list of this file alone; false when it is too large or the relay server would not read it back. */
    private static boolean write(ByteBuffer item, Queued queued) {
        try {
            item.clear();
            item.putInt(1);
            item.put(HandlerUtils.hashToBytes(queued.file().hash()));
            item.putInt(0);
            item.putShort((short) 0);
            Tag.writeList(item, tags(queued.file(), queued.origin()));
        } catch (RuntimeException e) {
            return false;
        }
        List<FileMetadata> read = ServerSearchBridge.decodeSearchResult(Arrays.copyOf(item.array(), item.position()), true);
        return read != null && read.size() == 1;
    }

    /**
     * The code of {@code origin} in {@link #ORIGIN_TAG}: fixed values, not the enum's order, which may change between
     * the versions of the two servers.
     */
    static int originCode(FileSource origin) {
        return switch (origin) {
            case CLIENT_PUSH -> 1;
            case CLIENT_PUSH_V1 -> 2;
            case KAD_SEARCH -> 3;
            case SERVER_SEARCH -> 4;
            case SERVER_INDEX_UPDATE -> 5;
            case RELAY_FEED -> 6;
            case UNKNOWN -> 0;
        };
    }

    /** The channel of {@code code}; UNKNOWN for 0 or a code of a later version. */
    static FileSource origin(long code) {
        for (FileSource source : FileSource.values()) {
            if (originCode(source) == code) return source;
        }
        return FileSource.UNKNOWN;
    }

    /** Name, size, type, the media tags the index keeps, the source counts and the channel. */
    static List<Tag> tags(FileMetadata file, FileSource origin) {
        List<Tag> tags = new ArrayList<>();
        tags.add(new Tag(Tag.TYPE_STRING, Tag.NAME_FILENAME, file.name()));
        tags.add(new Tag(Tag.TYPE_INTEGER, Tag.NAME_FILESIZE, (int) (file.size() & 0xFFFFFFFFL)));
        if (file.size() > 0xFFFFFFFFL) {
            tags.add(new Tag(Tag.TYPE_INTEGER, Tag.NAME_FILESIZE_HI, (int) (file.size() >>> 32)));
        }
        if (file.type() != null && !file.type().isEmpty()) {
            tags.add(new Tag(Tag.TYPE_STRING, Tag.NAME_FILETYPE, file.type()));
        }
        FileMetadata indexed = file.indexed();
        if (indexed.tags() != null) {
            for (Tag tag : indexed.tags()) {
                if (!Tag.NAME_SOURCES.equals(tag.name()) && !ORIGIN_TAG.equals(tag.name()) && !oversized(tag)) tags.add(tag);
            }
        }
        // The real count, 0 included: the relay server decides what it keeps
        tags.add(new Tag(Tag.TYPE_INTEGER, Tag.NAME_SOURCES, file.sourceCount()));
        int complete = file.completeSourceCount();
        if (complete > 0) tags.add(new Tag(Tag.TYPE_INTEGER, Tag.NAME_COMPLETE_SOURCES, complete));
        tags.add(new Tag(Tag.TYPE_INTEGER, ORIGIN_TAG, originCode(origin)));
        return tags;
    }

    private static boolean oversized(Tag tag) {
        return switch (tag.value()) {
            case String text -> text.length() > MAX_TAG_LENGTH;
            case byte[] bytes -> bytes.length > MAX_TAG_LENGTH;
            default -> false;
        };
    }

    static byte[] gzip(byte[] data) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(data.length / 3 + 64);
        try (GZIPOutputStream zip = new GZIPOutputStream(out)) {
            zip.write(data);
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
        return out.toByteArray();
    }

    private static Transport httpTransport() {
        // Its own client: no redirect may take the token elsewhere
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        return (uri, secret, body) -> {
            HttpRequest request = HttpRequest.newBuilder(uri)
                    .timeout(Duration.ofSeconds(30))
                    .header("Authorization", "Bearer " + secret)
                    .header("Content-Type", "application/octet-stream")
                    .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                    .build();
            try {
                return client.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted", e);
            }
        };
    }

    /** Counters for the admin panel. */
    public Map<String, Object> stats() {
        Map<String, Object> stats = new LinkedHashMap<>();
        URI uri = target.get();
        stats.put("target", uri == null ? "" : uri.toString());
        synchronized (lock) {
            stats.put("queued", queue.size());
            stats.put("offered", offered);
            stats.put("alreadyQueued", skipped);
            stats.put("sent", sent);
            stats.put("batches", batches);
            stats.put("dropped", dropped);
            stats.put("failures", failures);
        }
        stats.put("lastError", lastError);
        stats.put("lastSentAt", lastSentAt);
        return stats;
    }

    /** Files waiting for the relay server. */
    int queued() {
        synchronized (lock) {
            return queue.size();
        }
    }

    /** Tries to post what waits (a few seconds at most), then stops; the files still waiting are lost. */
    @Override
    public void close() {
        if (!running) return;
        long until = System.currentTimeMillis() + 5_000;
        while (System.currentTimeMillis() < until && queued() > 0) {
            Flush flush = flushOnce();
            if (flush != Flush.SENT && flush != Flush.MORE) break;
        }
        running = false;
        synchronized (lock) {
            lock.notifyAll();
        }
        Thread current = thread;
        if (current != null) current.interrupt();
        int left = queued();
        if (left > 0) log.warn("Relay feed stopped: {} files not sent to the relay server", left);
    }
}
