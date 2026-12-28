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

import org.jemule.network.handler.SearchHandler;
import org.jemule.protocol.FileTypes;
import org.jemule.protocol.Tag;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** What a client can put in the tags of a file it publishes: one tag of each name, and a type of a reasonable length. */
class PublishedTagsTest {
    private static final String LENGTH = Tag.idName((char) 0xD3);
    private static final String HASH = "0123456789ABCDEF0123456789ABCDEF";

    private static List<Tag> indexed(Tag... tags) {
        return new FileMetadata(HASH, "concert.avi", 700, "Video", List.of(tags)).indexed().tags();
    }

    @Test
    void theIndexKeepsOneTagOfEachName() {
        Tag first = new Tag(Tag.TYPE_INTEGER, LENGTH, 60);
        assertEquals(List.of(first), indexed(first, new Tag(Tag.TYPE_INTEGER, LENGTH, 90)));
        FileMetadata reported = FileMetadata.withoutSources(HASH, "concert.avi", 700, "Video",
                List.of(new Tag(Tag.TYPE_INTEGER, Tag.NAME_SOURCES, 5), new Tag(Tag.TYPE_INTEGER, Tag.NAME_SOURCES, 9)));
        assertEquals(1, reported.indexed().tags().size());
        assertEquals(5, reported.indexed().sourceCount());
    }

    @Test
    void anOversizedTypeIsUnknown() {
        assertEquals("Video", FileTypes.fromTag(new Tag(Tag.TYPE_STRING, Tag.NAME_FILETYPE, "Video")));
        String type = FileTypes.fromTag(new Tag(Tag.TYPE_STRING, Tag.NAME_FILETYPE, "x".repeat(5_000)));
        assertEquals("", type);
        // the largest name: its result still fits
        SearchHandler.encodeSearchResult(new FileMetadata(HASH, "\u20AC".repeat(255), 700,
                FileTypes.fromTag(new Tag(Tag.TYPE_STRING, Tag.NAME_FILETYPE, "\u20AC".repeat(FileTypes.MAX_LENGTH)))));
    }
}
