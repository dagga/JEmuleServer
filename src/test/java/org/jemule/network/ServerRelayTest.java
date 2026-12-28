package org.jemule.network;

import org.jemule.config.ServerConfig;
import org.jemule.core.ClientState;
import org.jemule.core.FileIndex;
import org.jemule.protocol.Tag;
import org.jemule.core.FileMetadata;
import org.jemule.network.handler.FoundSource;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class ServerRelayTest {

    /** A relay server answering with {@code pages} pages of 300 files, then sources. */
    private static final class FakeRelay {
        /** The answer to every search; null: {@link #page}. */
        volatile byte[] answer;
        final List<String> requests = new CopyOnWriteArrayList<>();
        final AtomicInteger logins = new AtomicInteger();
        final AtomicLong clock = new AtomicLong(1_000_000L);
        volatile int pages = 5;
        volatile boolean unreachable;
        volatile boolean cutNextRequest;
        /** Every request fails: the relay server went down. */
        volatile boolean cutAll;
        volatile byte[] sources = new byte[17];
        /** While not null, every request waits for it: the sessions stay busy. */
        volatile CountDownLatch gate;
        final AtomicInteger started = new AtomicInteger();

        ServerRelay.Session open() throws IOException {
            if (unreachable) throw new IOException("connection refused");
            logins.incrementAndGet();
            AtomicInteger page = new AtomicInteger();
            return new ServerRelay.Session() {
                public ServerUpdateSession.Answer search(byte[] tree) throws IOException {
                    hold();
                    cut();
                    requests.add("search");
                    page.set(1);
                    return new ServerUpdateSession.Answer(page(1), 10);
                }

                public ServerUpdateSession.Answer more() {
                    requests.add("more");
                    return new ServerUpdateSession.Answer(page(page.incrementAndGet()), 10);
                }

                public byte[] sources(byte[] request) throws IOException {
                    hold();
                    cut();
                    requests.add("sources");
                    return sources;
                }

                public void close() {
                }
            };
        }

        private void hold() throws IOException {
            started.incrementAndGet();
            CountDownLatch g = gate;
            if (g == null) return;
            try {
                if (!g.await(10, TimeUnit.SECONDS)) throw new IOException("gate never opened");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException(e);
            }
        }

        /** Waits until {@code count} requests reached the relay server. */
        void awaitStarted(int count) throws InterruptedException {
            long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (started.get() < count) {
                if (System.nanoTime() > end) throw new AssertionError(started.get() + " requests started, not " + count);
                Thread.sleep(5);
            }
        }

        private void cut() throws IOException {
            if (cutAll) throw new IOException("relay server down");
            if (cutNextRequest) {
                cutNextRequest = false;
                throw new IOException("session closed by the server");
            }
        }

        /** Page {@code n}: 300 distinct files, with the "more" flag while pages remain. */
        byte[] page(int n) {
            if (answer != null) return answer;
            byte[] page = ServerIndexUpdaterTest.searchResult(300, 5, "page" + n);
            page[page.length - 1] = (byte) (n < pages ? 1 : 0);
            return page;
        }
    }

    private static ServerRelay relay(FakeRelay fake, String server) {
        return relay(fake, server, new FileIndex(null));
    }

    private static ServerRelay relay(FakeRelay fake, String server, FileIndex index) {
        return new ServerRelay(() -> server, index, null,
                (endpoint, hash) -> fake.open(), fake.clock::get);
    }

    private static byte[] tree() {
        return ServerIndexUpdater.SearchTrees.build("concert", null, null);
    }

    @Test
    void nothingIsRelayedWithoutARelayServer() {
        FakeRelay fake = new FakeRelay();
        try (ServerRelay relay = relay(fake, "")) {
            assertFalse(relay.active(), "no relay server configured");
            assertNull(relay.forkSearch(tree(), ServerRelay.MAX_PAGES));
            assertNull(relay.forkSources(new byte[20]));
            assertEquals(0, relay.announce().length, "no server pushed to the clients");
        }
        assertEquals(0, fake.logins.get());
    }

    @Test
    void theRelayModeHoldsWhateverTheLocalIndex() {
        // Before 1.5.1 the relay only took over once the local index was full
        try (ServerRelay relay = relay(new FakeRelay(), "192.0.2.1:4661")) {
            assertTrue(relay.active());
        }
    }

    @Test
    void theSearchIsPlayedOnTheRelayServerWithTheMorePages() throws Exception {
        FakeRelay fake = new FakeRelay();
        try (ServerRelay relay = relay(fake, "192.0.2.1:4661")) {
            assertTrue(relay.active());
            List<FileMetadata> found = relay.forkSearch(tree(), ServerRelay.MAX_PAGES).get(5, TimeUnit.SECONDS);
            assertEquals(900, found.size(), "three pages of 300");
            assertEquals(List.of("search", "more", "more"), fake.requests);

            fake.requests.clear();
            fake.pages = 1;
            assertEquals(300, relay.forkSearch(tree(), ServerRelay.MAX_PAGES).get(5, TimeUnit.SECONDS).size());
            assertEquals(List.of("search"), fake.requests, "no More once the relay server has nothing more");
            assertEquals(1, fake.logins.get(), "the session is kept for the next searches");

            fake.requests.clear();
            fake.pages = 5;
            assertEquals(300, relay.forkSearch(tree(), 1).get(5, TimeUnit.SECONDS).size(), "a UDP search: one page");
        }
    }

    @Test
    void theClientsLearnTheRelayServerAtLogin() throws Exception {
        try (ServerRelay relay = relay(new FakeRelay(), "192.0.2.1:4661")) {
            assertArrayEquals(new byte[]{(byte) 192, 0, 2, 1, (byte) (4661 & 0xFF), (byte) (4661 >> 8)}, relay.announce());
            assertEquals(1L, relay.stats().get("announcedLogins"));
            assertTrue(relay.isRelayServer(InetAddress.getByName("192.0.2.1")));
            assertFalse(relay.isRelayServer(InetAddress.getByName("192.0.2.2")));
            assertEquals("192.0.2.1:4661", relay.describe());
        }
    }

    @Test
    void onlyTheHighIdSourcesOfTheRelayServerAreKept() throws Exception {
        FakeRelay fake = new FakeRelay();
        ByteBuffer answer = ByteBuffer.allocate(16 + 1 + 3 * 6).order(ByteOrder.LITTLE_ENDIAN);
        answer.put(new byte[16]).put((byte) 3);
        answer.putInt(0x0A0B0C0D).putShort((short) 4662);   // HighID
        answer.putInt(1234).putShort((short) 4662);         // LowID on the relay server: unreachable from here
        answer.putInt(0x01020304).putShort((short) 0);      // no port
        fake.sources = answer.array();
        try (ServerRelay relay = relay(fake, "192.0.2.1:4661")) {
            List<FoundSource> found = relay.forkSources(new byte[20]).get(5, TimeUnit.SECONDS);
            assertEquals(1, found.size());
            assertEquals(0x0A0B0C0DL, found.getFirst().id());
            assertEquals(4662, found.getFirst().port());
        }
    }

    @Test
    void aSessionClosedByTheRelayServerIsOpenedAgainOnce() throws Exception {
        FakeRelay fake = new FakeRelay();
        fake.pages = 1;
        try (ServerRelay relay = relay(fake, "192.0.2.1:4661")) {
            relay.forkSearch(tree(), 1).get(5, TimeUnit.SECONDS);
            fake.cutNextRequest = true;
            assertEquals(300, relay.forkSearch(tree(), 1).get(5, TimeUnit.SECONDS).size());
            assertEquals(2, fake.logins.get());
            assertEquals(0L, relay.stats().get("failures"));
        }
    }

    @Test
    void anUnreachableRelayServerIsLeftAloneForAWhile() throws Exception {
        FakeRelay fake = new FakeRelay();
        fake.unreachable = true;
        try (ServerRelay relay = relay(fake, "192.0.2.1:4661")) {
            assertNull(relay.forkSearch(tree(), 1).get(5, TimeUnit.SECONDS), "no answer: the local index answers");
            assertEquals(1L, relay.stats().get("failures"));
            fake.unreachable = false;
            assertNull(relay.forkSearch(tree(), 1).get(5, TimeUnit.SECONDS), "within the retry delay");
            assertEquals(List.of(), relay.forkSources(new byte[20]).get(5, TimeUnit.SECONDS), "no source either");
            assertEquals(0, fake.logins.get());
            fake.clock.addAndGet(ServerRelay.RETRY_AFTER);
            fake.pages = 1;
            assertEquals(300, relay.forkSearch(tree(), 1).get(5, TimeUnit.SECONDS).size());
        }
    }

    @Test
    void theSourceRequestsAboveTheQueueStayLocal() throws Exception {
        FakeRelay fake = new FakeRelay();
        fake.pages = 1;
        fake.gate = new CountDownLatch(1);
        try (ServerRelay relay = relay(fake, "192.0.2.1:4661")) {
            List<CompletableFuture<List<FoundSource>>> waiting = new ArrayList<>();
            for (int i = 0; i < ServerRelay.SESSIONS; i++) waiting.add(relay.forkSources(new byte[20]));
            fake.awaitStarted(ServerRelay.SESSIONS);
            for (int i = 0; i < ServerRelay.MAX_QUEUED_SOURCES; i++) waiting.add(relay.forkSources(new byte[20]));
            assertEquals(ServerRelay.MAX_QUEUED_SOURCES, relay.stats().get("queued"));

            CompletableFuture<List<FoundSource>> refused = relay.forkSources(new byte[20]);
            assertTrue(refused.isDone(), "answered at once: no source from the relay server");
            assertEquals(List.of(), refused.get());
            assertEquals(1L, relay.stats().get("rejected"));

            CompletableFuture<List<FileMetadata>> search = relay.forkSearch(tree(), 1);
            assertFalse(search.isDone(), "a search still finds room behind the source requests");

            fake.gate.countDown();
            for (CompletableFuture<List<FoundSource>> f : waiting) assertNotNull(f.get(5, TimeUnit.SECONDS));
            assertEquals(300, search.get(5, TimeUnit.SECONDS).size());
            assertEquals(1L + ServerRelay.SESSIONS + ServerRelay.MAX_QUEUED_SOURCES, fake.started.get());
        }
    }

    @Test
    void theSearchesAboveTheQueueStayLocal() throws Exception {
        FakeRelay fake = new FakeRelay();
        fake.pages = 1;
        fake.gate = new CountDownLatch(1);
        try (ServerRelay relay = relay(fake, "192.0.2.1:4661")) {
            List<CompletableFuture<List<FileMetadata>>> waiting = new ArrayList<>();
            for (int i = 0; i < ServerRelay.SESSIONS; i++) waiting.add(relay.forkSearch(tree(), 1));
            fake.awaitStarted(ServerRelay.SESSIONS);
            for (int i = 0; i < ServerRelay.MAX_QUEUED; i++) waiting.add(relay.forkSearch(tree(), 1));
            CompletableFuture<List<FileMetadata>> refused = relay.forkSearch(tree(), 1);
            assertTrue(refused.isDone());
            assertNull(refused.get(), "the local index answers");
            assertEquals(1L, relay.stats().get("rejected"));
            fake.gate.countDown();
            for (CompletableFuture<List<FileMetadata>> f : waiting) assertEquals(300, f.get(5, TimeUnit.SECONDS).size());
        }
    }

    @Test
    void aRequestThatWaitedTooLongIsDropped() throws Exception {
        FakeRelay fake = new FakeRelay();
        fake.gate = new CountDownLatch(1);
        try (ServerRelay relay = relay(fake, "192.0.2.1:4661")) {
            List<CompletableFuture<List<FoundSource>>> busy = new ArrayList<>();
            for (int i = 0; i < ServerRelay.SESSIONS; i++) busy.add(relay.forkSources(new byte[20]));
            fake.awaitStarted(ServerRelay.SESSIONS);
            CompletableFuture<List<FoundSource>> late = relay.forkSources(new byte[20]);
            fake.clock.addAndGet(ServerRelay.MAX_WAIT + 1);
            fake.gate.countDown();
            assertEquals(List.of(), late.get(5, TimeUnit.SECONDS));
            for (CompletableFuture<List<FoundSource>> f : busy) f.get(5, TimeUnit.SECONDS);
            assertEquals(ServerRelay.SESSIONS, fake.started.get(), "never played on the relay server");
            assertEquals(1L, relay.stats().get("expired"));
        }
    }

    @Test
    void theRequestsQueuedBeforeAFailureDoNotOpenSessions() throws Exception {
        FakeRelay fake = new FakeRelay();
        try (ServerRelay relay = relay(fake, "192.0.2.1:4661")) {
            // SESSIONS sessions opened, then idle
            fake.gate = new CountDownLatch(1);
            List<CompletableFuture<List<FoundSource>>> first = new ArrayList<>();
            for (int i = 0; i < ServerRelay.SESSIONS; i++) first.add(relay.forkSources(new byte[20]));
            fake.awaitStarted(ServerRelay.SESSIONS);
            fake.gate.countDown();
            for (CompletableFuture<List<FoundSource>> f : first) f.get(5, TimeUnit.SECONDS);
            assertEquals(ServerRelay.SESSIONS, fake.logins.get());

            // The sessions are busy, requests wait; then the relay server goes down
            fake.gate = new CountDownLatch(1);
            fake.started.set(0);
            List<CompletableFuture<List<FoundSource>>> busy = new ArrayList<>();
            for (int i = 0; i < ServerRelay.SESSIONS; i++) busy.add(relay.forkSources(new byte[20]));
            fake.awaitStarted(ServerRelay.SESSIONS);
            List<CompletableFuture<List<FoundSource>>> queued = new ArrayList<>();
            for (int i = 0; i < 10; i++) queued.add(relay.forkSources(new byte[20]));
            fake.unreachable = true;
            fake.cutAll = true;
            fake.gate.countDown();
            for (CompletableFuture<List<FoundSource>> f : busy) assertEquals(List.of(), f.get(5, TimeUnit.SECONDS));
            for (CompletableFuture<List<FoundSource>> f : queued) assertEquals(List.of(), f.get(5, TimeUnit.SECONDS));
            assertEquals(ServerRelay.SESSIONS, fake.started.get(), "the queued requests stay local");
            long failures = (Long) relay.stats().get("failures");
            assertTrue(failures >= 1 && failures <= ServerRelay.SESSIONS,
                    "one failure per busy session at most, none for the queued requests: " + failures);
        }
    }

    @Test
    void theMoreFlagIsReadAfterTheResults() {
        FakeRelay fake = new FakeRelay();
        fake.pages = 2;
        assertTrue(ServerSearchBridge.moreAvailable(fake.page(1)));
        assertFalse(ServerSearchBridge.moreAvailable(fake.page(2)));
        assertFalse(ServerSearchBridge.moreAvailable(new byte[]{0, 0, 0}));
    }

    @Test
    void theRelayServerIsAHostAndPortInTheConfiguration() {
        Properties props = new Properties();
        props.setProperty("relayServer", " main.example.net:4661 ");
        ServerConfig config = ServerConfig.fromProperties(props);
        assertEquals("main.example.net:4661", config.relayServer());
        assertEquals("main.example.net:4661", config.toProperties().get("relayServer"));
        assertEquals("main.example.net:4661", config.withPort(4662).relayServer(), "kept by the other settings");
        assertEquals("", ServerConfig.DEFAULT.relayServer());
        props.setProperty("relayServer", "main.example.net");
        assertThrows(IllegalArgumentException.class, () -> ServerConfig.fromProperties(props));
    }

    /** An OP_SEARCHRESULT entry: file {@code i} with these source and complete source counts. */
    private static void result(java.nio.ByteBuffer out, int i, int sources, int complete) {
        out.put(org.jemule.network.handler.HandlerUtils.hashToBytes(String.format("%032X", i))).putInt(0).putShort((short) 0);
        Tag.writeList(out, List.of(new Tag(Tag.TYPE_STRING, Tag.NAME_FILENAME, "concert " + i + ".avi"),
                new Tag(Tag.TYPE_INTEGER, Tag.NAME_FILESIZE, 1_000), new Tag(Tag.TYPE_INTEGER, Tag.NAME_SOURCES, sources),
                new Tag(Tag.TYPE_INTEGER, Tag.NAME_COMPLETE_SOURCES, complete)));
    }

    @Test
    void theHigherOfTheRelayServersCountAndOfTheClientsHereIsShown() throws Exception {
        FileIndex index = new FileIndex(null);
        RelayFeed feed = new RelayFeed(() -> true, () -> null, () -> "");
        index.setRelayFeed(feed);
        for (int c = 1; c <= 3; c++) {
            ClientState client = new ClientState(java.net.InetAddress.getByName("192.0.2." + c), 4662, c, 0,
                    new java.util.concurrent.atomic.AtomicLong());
            client.setListenPort(4662);
            for (int file = 1; file <= 3; file++) {
                String hash = String.format("%032X", file);
                if (c == 3) client.partialHashes().add(hash);
                FileMetadata published = new FileMetadata(hash, "concert " + file + ".avi", 1_000, "Video");
                published.sources().put(FileIndex.sourceKey(client), client);
                index.addFile(published, org.jemule.core.FileSource.CLIENT_PUSH);
            }
        }
        java.nio.ByteBuffer page = java.nio.ByteBuffer.allocate(4096).order(java.nio.ByteOrder.LITTLE_ENDIAN).putInt(5);
        result(page, 1, 1, 0);
        result(page, 2, 9, 7);
        result(page, 3, 0, 0);
        result(page, 4, 6, 5);
        result(page, 5, 0, 0);
        page.put((byte) 0);
        FakeRelay fake = new FakeRelay();
        fake.answer = java.util.Arrays.copyOf(page.array(), page.position());
        try (ServerRelay relay = relay(fake, "192.0.2.1:4661", index)) {
            List<String> shown = relay.forkSearch(tree(), 1).get(5, TimeUnit.SECONDS).stream()
                    .map(f -> f.name() + " " + f.sourceCount() + "/" + f.completeSourceCount()).toList();
            assertEquals(List.of("concert 1.avi 3/2", // the clients here
                    "concert 2.avi 9/7",              // the relay server's
                    "concert 3.avi 3/2",              // no source there
                    "concert 4.avi 6/5"), shown, "concert 5.avi has no source anywhere");
        }
    }
}
