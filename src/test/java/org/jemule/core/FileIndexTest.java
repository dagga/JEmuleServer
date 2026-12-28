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

package org.jemule.core;

import org.jemule.protocol.Tag;
import org.jemule.security.ChildAbuseFilter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/** What the Lucene index does apart from {@link HeapFileIndex} ({@code LuceneIndexComparisonTest} compares them). */
class FileIndexTest {
    private static final SearchQuery LINUX = new SearchQuery.TermQuery("linux", SearchQuery.ID_FILENAME);

    private static FileMetadata file(String hash, String name, int sources) {
        return FileMetadata.withoutSources(hash, name, 1_000_000L, "Pro",
                List.of(new Tag(Tag.TYPE_INTEGER, Tag.NAME_SOURCES, sources)));
    }

    private static ClientState client(int id) {
        return new ClientState(InetAddress.getLoopbackAddress(), 4662, id, System.currentTimeMillis(), new AtomicLong());
    }

    private static FileMetadata publishedBy(String hash, String name, ClientState client) {
        ConcurrentHashMap<String, ClientState> sources = new ConcurrentHashMap<>();
        sources.put(FileIndex.sourceKey(client), client);
        client.publishedHashes().add(hash);
        return new FileMetadata(hash, name, 1_000_000L, "Pro", List.of(), sources);
    }

    private static List<String> hashes(List<FileMetadata> files) {
        return files.stream().map(FileMetadata::hash).toList();
    }

    @Test
    void theWritesReachTheSearchesAtTheRefreshButTheLookupsAtOnce() {
        FileIndex index = new FileIndex(null);
        index.refreshEvery(3_600_000); // never during the test
        try (index) {
            index.addFile(file("0123456789ABCDEF0123456789ABCDEF", "linux.iso", 3));
            assertTrue(index.contains("0123456789abcdef0123456789abcdef"), "case ignored");
            assertEquals(1, index.fileCount());
            assertEquals(List.of(), index.searchComplex(LINUX, 10));
            index.refresh();
            assertEquals(List.of("0123456789ABCDEF0123456789ABCDEF"), hashes(index.searchComplex(LINUX, 10)));

            assertTrue(index.removeFile("0123456789abcdef0123456789abcdef"));
            assertFalse(index.contains("0123456789ABCDEF0123456789ABCDEF"));
            assertFalse(index.removeFile("0123456789ABCDEF0123456789ABCDEF"), "already removed");
            assertEquals(0, index.fileCount());
            index.refresh();
            assertEquals(List.of(), index.searchComplex(LINUX, 10));

            index.addFile(file("0123456789ABCDEF0123456789ABCDEF", "linux again.iso", 1));
            assertTrue(index.contains("0123456789ABCDEF0123456789ABCDEF"), "added again after its removal");
        }
    }

    @Test
    void eachStartRebuildsTheIndexFromTheDatabase(@TempDir Path dir) throws Exception {
        Path indexPath = dir.resolve("db.index");
        try (DatabaseManager db = new DatabaseManager(dir.resolve("db").toString())) {
            try (FileIndex index = new FileIndex(db, null, ChildAbuseFilter.defaults(), indexPath)) {
                index.addFiles(List.of(file("11111111111111111111111111111111", "linux one.iso", 2),
                        file("22222222222222222222222222222222", "linux two.iso", 5)));
                index.removeFile("11111111111111111111111111111111");
            }
            try (FileIndex index = new FileIndex(db, null, ChildAbuseFilter.defaults(), indexPath)) {
                assertEquals(1, index.fileCount());
                List<FileMetadata> found = index.searchComplex(LINUX, 10);
                assertEquals(List.of("22222222222222222222222222222222"), hashes(found));
                assertEquals(5, found.getFirst().sourceCount());
            }
            try (Stream<Path> files = Files.list(indexPath)) {
                assertTrue(files.findAny().isPresent(), "the index is on disk");
            }
        }
    }

    @Test
    void anIndexClosedCleanlyIsReopenedWhileTheDatabaseDidNotChange(@TempDir Path dir) throws Exception {
        Path indexPath = dir.resolve("db.index");
        try (DatabaseManager db = new DatabaseManager(dir.resolve("db").toString())) {
            try (FileIndex index = new FileIndex(db, null, ChildAbuseFilter.defaults(), indexPath)) {
                assertFalse(index.reused(), "no index yet");
                index.addFiles(List.of(file("11111111111111111111111111111111", "linux one.iso", 2),
                        file("22222222222222222222222222222222", "linux two.iso", 5)));
                index.addFile(FileMetadata.withoutSources("33333333333333333333333333333333", "song.mp3", 10L, "Audio",
                        List.of(new Tag(Tag.TYPE_STRING, Tag.idName(SearchQuery.ID_MEDIA_ARTIST), "Some Linux Band"))));
                index.removeFile("11111111111111111111111111111111");
            }
            try (FileIndex index = new FileIndex(db, null, ChildAbuseFilter.defaults(), indexPath)) {
                assertTrue(index.reused());
                assertEquals(2, index.fileCount());
                assertEquals(List.of("22222222222222222222222222222222"), hashes(index.searchComplex(
                        new SearchQuery.TermQuery("inu", SearchQuery.ID_FILENAME), 10)), "the words are known again");
                assertEquals(List.of("33333333333333333333333333333333"), hashes(index.searchComplex(
                        new SearchQuery.TermQuery("linux band", SearchQuery.ID_MEDIA_ARTIST), 10)), "the tag values too");
                assertEquals(5, index.searchComplex(LINUX, 10).getFirst().sourceCount());
                index.addFile(file("44444444444444444444444444444444", "linux four.iso", 1));
                index.closeWithoutToken(); // a crash: the database has the fourth file, the index's commit does not
            }
            try (FileIndex index = new FileIndex(db, null, ChildAbuseFilter.defaults(), indexPath)) {
                assertFalse(index.reused(), "rebuilt after a crash");
                assertEquals(3, index.fileCount());
            }
            try (FileIndex index = new FileIndex(db, null, ChildAbuseFilter.defaults(), indexPath)) {
                assertTrue(index.reused());
            }
            db.setStat(FileIndex.INDEX_TOKEN_STAT, 42); // another database, or a backup restored
            try (FileIndex index = new FileIndex(db, null, ChildAbuseFilter.defaults(), indexPath)) {
                assertFalse(index.reused());
                assertEquals(3, index.fileCount());
            }
            java.util.Properties keywords = new java.util.Properties();
            keywords.setProperty("banned", "linux");
            try (FileIndex index = new FileIndex(db, null, ChildAbuseFilter.fromProperties(keywords), indexPath)) {
                assertFalse(index.reused(), "files to check with other keywords");
                assertEquals(1, index.fileCount(), "the files of the new keywords deleted from the database");
            }
        }
    }

    @Test
    void anIndexThisVersionCannotReadIsRebuilt(@TempDir Path dir) throws Exception {
        Path indexPath = dir.resolve("db.index");
        try (DatabaseManager db = new DatabaseManager(dir.resolve("db").toString())) {
            try (FileIndex index = new FileIndex(db, null, ChildAbuseFilter.defaults(), indexPath)) {
                index.addFile(file("11111111111111111111111111111111", "linux one.iso", 2));
            }
            // As an older version finds the index of a newer one: its codec unknown
            try (Stream<Path> files = Files.list(indexPath)) {
                for (Path file : files.filter(f -> f.getFileName().toString().startsWith("segments_")).toList()) {
                    byte[] bytes = Files.readAllBytes(file);
                    String text = new String(bytes, java.nio.charset.StandardCharsets.ISO_8859_1)
                            .replace(FileIndexCodec.NAME, "JEmuleFileIndex9");
                    Files.write(file, text.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
                }
            }
            try (FileIndex index = new FileIndex(db, null, ChildAbuseFilter.defaults(), indexPath)) {
                assertFalse(index.reused());
                assertEquals(List.of("11111111111111111111111111111111"), hashes(index.searchComplex(LINUX, 10)));
            }
        }
    }

    @Test
    void anIndexTheDatabaseCouldNotFillIsRebuiltAtTheNextStart(@TempDir Path dir) {
        // A database read that fails after one file (/tmp full, a lost connection...)
        DatabaseManager db = org.mockito.Mockito.mock(DatabaseManager.class);
        org.mockito.Mockito.when(db.forEachFile(org.mockito.ArgumentMatchers.any())).thenAnswer(call -> {
            java.util.function.Consumer<FileMetadata> consumer = call.getArgument(0);
            consumer.accept(file("11111111111111111111111111111111", "linux one.iso", 2));
            return false;
        });
        try (FileIndex index = new FileIndex(db, null, ChildAbuseFilter.defaults(), dir.resolve("db.index"))) {
            assertEquals(1, index.fileCount());
        }
        org.mockito.Mockito.verify(db, org.mockito.Mockito.never())
                .setStat(org.mockito.ArgumentMatchers.eq(FileIndex.INDEX_TOKEN_STAT), org.mockito.ArgumentMatchers.anyLong());
    }

    @Test
    void anotherIndexOnTheSameDirectoryStaysInTheHeap(@TempDir Path dir) {
        try (FileIndex first = new FileIndex(null, null, ChildAbuseFilter.defaults(), dir);
             FileIndex second = new FileIndex(null, null, ChildAbuseFilter.defaults(), dir)) {
            first.addFile(file("11111111111111111111111111111111", "linux one.iso", 1));
            second.addFile(file("22222222222222222222222222222222", "linux two.iso", 1));
            assertEquals(List.of("11111111111111111111111111111111"), hashes(first.searchComplex(LINUX, 10)));
            assertEquals(List.of("22222222222222222222222222222222"), hashes(second.searchComplex(LINUX, 10)));
        }
    }

    @Test
    void theOnlineSourcesCountAndAreTheOnlyCompleteOnes() {
        try (FileIndex index = new FileIndex(null)) {
            index.addFiles(List.of(file("11111111111111111111111111111111", "linux one.iso", 1),
                    file("22222222222222222222222222222222", "linux two.iso", 2),
                    file("33333333333333333333333333333333", "linux three.iso", 0)));
            ClientState a = client(1), b = client(2), c = client(3);
            for (ClientState client : List.of(a, b, c)) {
                index.addFile(publishedBy("11111111111111111111111111111111", "linux one.iso", client));
            }
            index.addFile(publishedBy("33333333333333333333333333333333", "linux three.iso", a));
            a.partialHashes().add("33333333333333333333333333333333");

            // Three online sources rank the first file above the second one's two
            assertEquals(List.of("11111111111111111111111111111111", "22222222222222222222222222222222",
                    "33333333333333333333333333333333"), hashes(index.searchComplex(LINUX, 10)));
            SearchQuery moreThanTwo = new SearchQuery.AndQuery(LINUX,
                    new SearchQuery.NumericQuery(SearchQuery.ID_SOURCES, SearchQuery.OP_GREATER, 2));
            assertEquals(List.of("11111111111111111111111111111111"), hashes(index.searchComplex(moreThanTwo, 10)));
            SearchQuery complete = new SearchQuery.AndQuery(LINUX,
                    new SearchQuery.NumericQuery(SearchQuery.ID_COMPLETE_SOURCES, SearchQuery.OP_GREATER, 0));
            assertEquals(List.of("11111111111111111111111111111111"), hashes(index.searchComplex(complete, 10)),
                    "the third file is partial on its only source");
            assertEquals(3, index.getSources("11111111111111111111111111111111", null, 10).size());

            for (ClientState client : List.of(a, b, c)) index.removeSource(client);
            assertEquals(List.of(), index.searchComplex(complete, 10));
            assertEquals(List.of(), index.getSources("11111111111111111111111111111111", null, 10));
            assertEquals(List.of(), index.searchComplex(moreThanTwo, 10),
                    "the count the online sources raised leaves with them");
            assertEquals(1, index.searchComplex(LINUX, 10).stream()
                    .filter(f -> f.hash().equals("11111111111111111111111111111111")).findFirst().orElseThrow()
                    .sourceCount(), "back to the reported count");
        }
    }

    @Test
    void aFileWithoutSourcePublishedByAClientTakesItsMetadata() {
        try (FileIndex index = new FileIndex(null)) {
            index.addFile(file("11111111111111111111111111111111", "old name.iso", 4));
            FileMetadata stored = index.addFile(publishedBy("11111111111111111111111111111111", "linux new name.iso",
                    client(1)));
            assertEquals("linux new name.iso", stored.name());
            assertEquals(4, stored.sourceCount(), "the known count is kept");
            assertEquals(List.of("11111111111111111111111111111111"), hashes(index.searchComplex(LINUX, 10)));
            assertEquals(List.of(), index.search("old", 10));
            assertEquals(1, index.fileCount());
        }
    }

    @Test
    void everyKindOfTagValueIsKept() {
        byte[] blob = {1, 2, 3};
        String longTitle = "é".repeat(40_000); // longer than a Lucene term and than writeUTF
        List<Tag> tags = List.of(new Tag(Tag.TYPE_STRING, Tag.idName(SearchQuery.ID_MEDIA_TITLE), longTitle),
                new Tag(Tag.TYPE_INT16, Tag.idName(SearchQuery.ID_MEDIA_BITRATE), (short) 192),
                new Tag(Tag.TYPE_BLOB, Tag.idName(SearchQuery.ID_MEDIA_CODEC), blob),
                new Tag(Tag.TYPE_INTEGER, Tag.NAME_SOURCES, 7));
        try (FileIndex index = new FileIndex(null)) {
            index.addFile(FileMetadata.withoutSources("11111111111111111111111111111111", "linux.ogg", 10L, "Audio", tags));
            FileMetadata found = index.searchComplex(new SearchQuery.AndQuery(LINUX,
                    new SearchQuery.TermQuery("éé", SearchQuery.ID_MEDIA_TITLE)), 10).getFirst();
            assertEquals(longTitle, found.tags().stream().filter(t -> t.name().equals(Tag.idName(SearchQuery.ID_MEDIA_TITLE)))
                    .findFirst().orElseThrow().value());
            assertEquals((short) 192, found.tags().stream()
                    .filter(t -> t.name().equals(Tag.idName(SearchQuery.ID_MEDIA_BITRATE))).findFirst().orElseThrow().value());
            assertArrayEquals(blob, (byte[]) found.tags().stream()
                    .filter(t -> t.name().equals(Tag.idName(SearchQuery.ID_MEDIA_CODEC))).findFirst().orElseThrow().value());
            assertEquals(7, found.sourceCount());
        }
    }

    @Test
    void theSearchesSeeTheWritesOnceTooManyWaitForTheRefresh() {
        FileIndex index = new FileIndex(null);
        index.refreshEvery(3_600_000);
        try (index) {
            for (int i = 0; i <= FileIndex.MAX_UNREFRESHED; i++) {
                index.addFile(file(String.format("%032X", i), "linux " + i + ".iso", 1));
            }
            assertEquals(FileIndex.MAX_UNREFRESHED + 1, index.fileCount());
            assertFalse(index.searchComplex(LINUX, 10).isEmpty(), "refreshed without waiting for the period");
        }
    }

    @Test
    void theSearchCacheOutlivesARefreshOfSourceCountsOnly() {
        FileIndex index = new FileIndex(null);
        index.refreshEvery(3_600_000);
        try (index) {
            index.addFile(file("11111111111111111111111111111111", "linux one.iso", 3));
            index.refresh();
            List<FileMetadata> first = index.search("linux", 10);
            assertEquals(3, first.getFirst().sourceCount());

            index.addFile(file("11111111111111111111111111111111", "linux one.iso", 7));
            index.refresh();
            assertSame(first, index.search("linux", 10), "kept: only a source count changed");
            assertEquals(7, index.searchComplex(LINUX, 10).getFirst().sourceCount(), "the index has the new count");

            index.addFile(file("22222222222222222222222222222222", "linux two.iso", 1));
            index.refresh();
            List<FileMetadata> afterNewFile = index.search("linux", 10);
            assertEquals(2, afterNewFile.size(), "a new file empties the cache once visible");
            assertEquals(7, afterNewFile.stream().mapToInt(FileMetadata::sourceCount).max().orElseThrow());

            assertTrue(index.removeFile("22222222222222222222222222222222"));
            index.search("linux", 10); // read before the refresh: still sees the removed file
            index.refresh();
            assertEquals(List.of("11111111111111111111111111111111"), hashes(index.search("linux", 10)),
                    "a removal empties the cache once visible");
        }
    }

    @Test
    void withoutRefreshPeriodEveryWriteEmptiesTheSearchCache() {
        try (FileIndex index = new FileIndex(null)) {
            index.addFile(file("11111111111111111111111111111111", "linux.iso", 3));
            assertEquals(3, index.search("linux", 10).getFirst().sourceCount());
            index.addFile(file("11111111111111111111111111111111", "linux.iso", 7));
            assertEquals(7, index.search("linux", 10).getFirst().sourceCount());
            assertEquals(0, index.refreshPeriodMillis());
        }
    }

    @Test
    void aNewRefreshPeriodReplacesThePreviousOne() throws InterruptedException {
        FileIndex index = new FileIndex(null);
        index.refreshEvery(3_600_000);
        try (index) {
            index.addFile(file("11111111111111111111111111111111", "linux.iso", 3));
            index.refresh();
            assertEquals(3, index.search("linux", 10).getFirst().sourceCount());

            index.refreshEvery(50);
            assertEquals(50, index.refreshPeriodMillis());
            index.addFile(file("11111111111111111111111111111111", "linux.iso", 7));
            index.addFile(file("22222222222222222222222222222222", "linux two.iso", 1));
            long deadline = System.nanoTime() + 10_000_000_000L;
            while (index.searchComplex(LINUX, 10).size() < 2 && System.nanoTime() < deadline) Thread.sleep(20);
            assertEquals(2, index.searchComplex(LINUX, 10).size(), "refreshed by the new period");
            while (index.search("linux", 10).getFirst().sourceCount() != 7 && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertEquals(7, index.search("linux", 10).getFirst().sourceCount(),
                    "a cached search lives at most one refresh period");
        }
    }

    @Test
    void aSearchReturnsTheHitsBelowTheLimitAndNoneWithoutMatch() {
        try (FileIndex index = new FileIndex(null)) {
            index.addFiles(List.of(file("11111111111111111111111111111111", "linux one.iso", 2),
                    file("22222222222222222222222222222222", "linux two.iso", 5),
                    file("33333333333333333333333333333333", "linux three.iso", 5),
                    file("44444444444444444444444444444444", "windows.iso", 9)));
            SearchQuery linuxAndWindows = new SearchQuery.AndQuery(LINUX,
                    new SearchQuery.TermQuery("windows", SearchQuery.ID_FILENAME));

            // Sorted by source count, the ties in index order
            assertEquals(List.of("22222222222222222222222222222222", "33333333333333333333333333333333",
                    "11111111111111111111111111111111"), hashes(index.searchComplex(LINUX, 1_000)));
            assertEquals(List.of(5, 5, 2), index.searchComplex(LINUX, 1_000).stream()
                    .map(FileMetadata::sourceCount).toList());
            assertEquals(List.of("22222222222222222222222222222222", "33333333333333333333333333333333"),
                    hashes(index.searchComplex(LINUX, 2)));
            assertEquals(List.of(), index.searchComplex(linuxAndWindows, 10), "words of the index, no file with both");
            assertEquals(List.of(), index.searchComplex(LINUX, 0));

            // Keyword search, in index order
            assertEquals(List.of("11111111111111111111111111111111", "22222222222222222222222222222222",
                    "33333333333333333333333333333333"), hashes(index.search("linux", 1_000)));
            assertEquals(List.of("11111111111111111111111111111111", "22222222222222222222222222222222"),
                    hashes(index.search("linux", 2)));
            assertEquals(List.of(), index.search("linux windows", 10));
            assertEquals(4, index.search("", 1_000).size(), "no keyword: every file");
            assertEquals(List.of(), index.search("linux", 0));
        }
    }

    /** #167: an interrupted client thread closed Lucene's lock file, and the next start rebuilt the whole index. */
    @Test
    void anInterruptedWriterDoesNotLoseTheIndexOnDisk(@TempDir Path dir) throws Exception {
        try (DatabaseManager db = new DatabaseManager(dir.resolve("db").toString())) {
            FileIndex index = new FileIndex(db, null, ChildAbuseFilter.defaults(), dir.resolve("index"));
            ClientState client = client(1);
            for (int i = 0; i < 50; i++) {
                index.addFile(publishedBy(String.format("%032x", i + 1), "linux part" + i + ".iso", client));
            }
            index.refresh();
            Thread leaving = new Thread(() -> {
                Thread.currentThread().interrupt();
                index.removeSource(client);
                index.refresh(); // writes files, each after a check of the lock
                assertTrue(Thread.currentThread().isInterrupted(), "the interrupt is kept for the caller");
            });
            leaving.start();
            leaving.join();
            index.close();
            try (FileIndex next = new FileIndex(db, null, ChildAbuseFilter.defaults(), dir.resolve("index"))) {
                assertTrue(next.reused(), "reopened, not rebuilt");
                assertEquals(50, next.fileCount());
            }
        }
    }

    @Test
    void theIndexClosesFromAnInterruptedThread(@TempDir Path dir) throws Exception {
        try (DatabaseManager db = new DatabaseManager(dir.resolve("db").toString())) {
            FileIndex index = new FileIndex(db, null, ChildAbuseFilter.defaults(), dir.resolve("index"));
            index.addFile(file("0123456789abcdef0123456789abcdef", "linux.iso", 3));
            Thread.currentThread().interrupt();
            index.close();
            assertTrue(Thread.interrupted(), "put back after the close");
            try (FileIndex next = new FileIndex(db, null, ChildAbuseFilter.defaults(), dir.resolve("index"))) {
                assertTrue(next.reused(), "reopened, not rebuilt");
            }
        }
    }

    /** The clients leaving when the server stops are taken out by the close, their files keep the reported count. */
    @Test
    void theOnlineSourcesLeaveWithTheClose(@TempDir Path dir) throws Exception {
        String alone = "0123456789abcdef0123456789abcdef", reported = "fedcba9876543210fedcba9876543210";
        try (DatabaseManager db = new DatabaseManager(dir.resolve("db").toString())) {
            FileIndex index = new FileIndex(db, null, ChildAbuseFilter.defaults(), dir.resolve("index"));
            index.addFile(file(reported, "linux two.iso", 2));
            List<ClientState> clients = new java.util.ArrayList<>();
            for (int i = 1; i <= 5; i++) {
                ClientState client = client(i);
                clients.add(client);
                index.addFile(publishedBy(alone, "linux one.iso", client));
                index.addFile(publishedBy(reported, "linux two.iso", client));
            }
            assertEquals(List.of(5, 5), index.searchComplex(LINUX, 10).stream().map(FileMetadata::sourceCount).toList());
            index.prepareClose();
            for (ClientState client : clients) index.removeSource(client);
            index.close();
            try (FileIndex next = new FileIndex(db, null, ChildAbuseFilter.defaults(), dir.resolve("index"))) {
                assertTrue(next.reused(), "reopened, not rebuilt");
                List<FileMetadata> found = next.searchComplex(LINUX, 10);
                assertEquals(List.of(reported, alone), hashes(found));
                assertEquals(List.of(2, 0), found.stream().map(FileMetadata::sourceCount).toList());
            }
        }
    }

    /** The threads that find too many writes waiting at the same time share one refresh. */
    @Test
    void theClientsLeavingTogetherShareARefresh() throws Exception {
        try (FileIndex index = new FileIndex(null)) {
            index.refreshEvery(3_600_000); // no other refresh during the test
            int clients = 1_000, files = 5 * FileIndex.MAX_UNREFRESHED / clients;
            List<ClientState> leaving = new java.util.ArrayList<>();
            for (int c = 0; c < clients; c++) {
                ClientState client = client(c + 1);
                leaving.add(client);
                List<FileMetadata> published = new java.util.ArrayList<>();
                for (int f = 0; f < files; f++) {
                    published.add(publishedBy(String.format("%032x", c * files + f + 1), "linux.iso", client));
                }
                index.addFiles(published);
            }
            index.refresh();
            long before = index.refreshCount();
            try (var threads = ServerThreads.clientExecutor()) {
                for (ClientState client : leaving) threads.submit(() -> index.removeSource(client));
            }
            long refreshes = index.refreshCount() - before;
            assertTrue(refreshes >= 1 && refreshes <= 5, "one per " + FileIndex.MAX_UNREFRESHED + " writes: " + refreshes);
        }
    }
}
