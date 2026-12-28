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

import org.jemule.config.ServerConfig;
import org.jemule.core.ClientFactory;
import org.jemule.core.ClientState;
import org.jemule.core.FileIndex;
import org.jemule.core.FileMetadata;
import org.jemule.core.FileSource;
import org.jemule.protocol.OpCode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;
import java.util.zip.GZIPInputStream;

import static org.jemule.network.EmuleTestSupport.*;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Relay mode and LowIDs (#85): a LowID only means something on the server that gave it. Nothing that identifies a LowID
 * client of the relay (ID, IP, port, user hash) goes to the relay server, and no LowID of the relay server comes back to
 * the relay's clients, who would have the relay call back its own client with the same number.
 * <p>
 * The end-to-end tests run a relay and its relay server, linked by proxies recording their bytes. The clients come from
 * other loopback addresses than the servers' 127.0.0.1: their IP can be looked for in the bytes, and the relay does not
 * take them for its relay server. A system with 127.0.0.1 only (macOS) skips them.
 */
class RelayLowIdTest {
    static final String TOKEN = "0123456789abcdef-relay-secret";
    static final String LOW_ID_IP = "127.45.67.89";
    static final String HIGH_ID_IP = "127.98.76.54";
    static final String REQUESTER_IP = "127.111.122.133";
    /** Bytes C3 5A: no text, no count and no ephemeral port of the recorded bytes has them. */
    static final int LOW_ID_PORT = 0x5AC3;
    static final byte[] LOW_ID_HASH = hash("a1b2c3d4e50ef7a8b9cadbecfd0e6fb1");
    static final byte[] HIGH_ID_HASH = hash("51525354550e5758595a5b5c5d5e6f60");
    static final byte[] REQUESTER_HASH = hash("71727374750e7778797a7b7c7d7e6f80");
    static final byte[] FILE = hash("0123456789abcdef0123456789abcdef");
    static final long SIZE = 700_000_000L;
    static final int NAT_CAPS = EMULE_DEFAULT_SRVCAPS | ClientState.SRVCAP_NATTRAVERSAL
            | ClientState.SRVCAP_HOLEPUNCH_EXTENSION;

    private final List<AutoCloseable> opened = new ArrayList<>();

    @AfterEach
    void close() throws Exception {
        for (AutoCloseable c : opened.reversed()) c.close();
    }

    <T extends AutoCloseable> T open(T closeable) {
        opened.add(closeable);
        return closeable;
    }

    /** Forwards connections to a local port and keeps the bytes of both directions. */
    static final class Recorder implements AutoCloseable {
        private record Link(ByteArrayOutputStream sent, ByteArrayOutputStream received) {
        }

        private final ServerSocket socket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        private final int target;
        private final List<Link> links = new CopyOnWriteArrayList<>();
        private final List<Socket> sockets = new CopyOnWriteArrayList<>();

        Recorder(int target) throws IOException {
            this.target = target;
            Thread.ofVirtual().start(this::accept);
        }

        int port() {
            return socket.getLocalPort();
        }

        private void accept() {
            while (!socket.isClosed()) {
                try {
                    Socket client = socket.accept();
                    sockets.add(client);
                    Socket server = new Socket("127.0.0.1", target);
                    sockets.add(server);
                    Link link = new Link(new ByteArrayOutputStream(), new ByteArrayOutputStream());
                    links.add(link);
                    Thread.ofVirtual().start(() -> pump(client, server, link.sent()));
                    Thread.ofVirtual().start(() -> pump(server, client, link.received()));
                } catch (IOException ignored) {
                    // closed, or the target went away
                }
            }
        }

        private static void pump(Socket from, Socket to, ByteArrayOutputStream copy) {
            try (from; to) {
                InputStream in = from.getInputStream();
                OutputStream out = to.getOutputStream();
                byte[] buffer = new byte[8192];
                int read;
                while ((read = in.read(buffer)) != -1) {
                    copy.write(buffer, 0, read); // kept before it is delivered
                    out.write(buffer, 0, read);
                    out.flush();
                }
            } catch (IOException ignored) {
                // the other side closed
            }
        }

        /** The bytes each connection sent to the target. */
        List<byte[]> sent() {
            return links.stream().map(link -> link.sent().toByteArray()).toList();
        }

        /** The bytes each connection got from the target. */
        List<byte[]> received() {
            return links.stream().map(link -> link.received().toByteArray()).toList();
        }

        @Override
        public void close() throws IOException {
            socket.close();
            for (Socket s : sockets) s.close();
        }
    }

    /** A client logged in to a server, from its own loopback address. */
    static final class Client implements AutoCloseable {
        final String ip;
        final int port;
        final byte[] userHash;
        final long id;
        final BlockingQueue<Packet> received = new LinkedBlockingQueue<>();
        private final Socket socket = new Socket();

        Client(int serverPort, String ip, int listenPort, byte[] userHash, int caps) throws Exception {
            this.ip = ip;
            this.port = listenPort;
            this.userHash = userHash;
            socket.bind(new InetSocketAddress(ip, 0));
            socket.connect(new InetSocketAddress("127.0.0.1", serverPort), 5000);
            Thread.ofVirtual().start(() -> {
                try {
                    while (true) received.add(Packet.read(socket.getInputStream(), 1 << 20));
                } catch (IOException ignored) {
                    // closed
                }
            });
            send(OpCode.LOGIN_REQUEST, loginRequest(userHash, listenPort, "client", caps));
            id = Integer.toUnsignedLong(littleEndian(await(OpCode.ID_CHANGE).data()).getInt());
        }

        void send(OpCode opcode, byte[] payload) throws IOException {
            new Packet(Packet.PROTOCOL_ED2K, opcode.value, payload).write(socket.getOutputStream(), false);
        }

        /** The next packet of this kind; the others received before it are dropped. */
        Packet await(OpCode opcode) throws InterruptedException {
            long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
            while (true) {
                Packet packet = received.poll(end - System.nanoTime(), TimeUnit.NANOSECONDS);
                assertNotNull(packet, "no " + opcode + " in time");
                if (packet.opcode() == opcode.value) return packet;
            }
        }

        /** The IDs of the next OP_FOUNDSOURCES, or OP_FOUNDSOURCES_OBFU. */
        List<Long> awaitSources(boolean obfuscated) throws InterruptedException {
            ByteBuffer b = littleEndian(await(obfuscated ? OpCode.SOURCES_RESULT_OBFU : OpCode.FOUND_SOURCES).data());
            b.position(16);
            List<Long> ids = new ArrayList<>();
            for (int count = b.get() & 0xFF; count > 0; count--) {
                ids.add(Integer.toUnsignedLong(b.getInt()));
                b.getShort();
                if (obfuscated && (b.get() & 0x80) != 0) b.position(b.position() + 16);
            }
            return ids;
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    static ByteBuffer littleEndian(byte[] data) {
        return ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
    }

    static byte[] getSources() {
        return ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN).put(FILE).putInt((int) SIZE).array();
    }

    static byte[] offer() {
        return offerFiles(completeFile(FILE, "holiday concert.avi", SIZE));
    }

    static int freePort() throws IOException {
        try (ServerSocket s = new ServerSocket(0)) {
            return s.getLocalPort();
        }
    }

    static void waitFor(String what, BooleanSupplier condition) throws InterruptedException {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
        while (!condition.getAsBoolean()) {
            assertTrue(System.nanoTime() < end, what);
            Thread.sleep(20);
        }
    }

    /** A running server without Kad, files nor downloads, with these other {@code settings}: key, value... */
    Server server(int port, String... settings) throws Exception {
        Properties props = new Properties();
        for (String empty : List.of("ipFilterPath", "childAbuseKeywordsPath", "geoIpUrl", "serverMetUrl")) {
            props.setProperty(empty, "");
        }
        props.setProperty("port", String.valueOf(port));
        props.setProperty("publicIp", "127.0.0.1");
        props.setProperty("databasePath", "mem:relay-low-id-" + port);
        props.setProperty("adminWebPort", "0");
        props.setProperty("kadEnabled", "false");
        for (int i = 0; i < settings.length; i += 2) props.setProperty(settings[i], settings[i + 1]);
        Server server = new Server(ServerConfig.fromProperties(props), new ClientFactory());
        open(server::stop);
        Thread.ofPlatform().daemon().start(() -> {
            try {
                server.start();
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
        waitFor("server not listening on " + port, () -> {
            try (Socket s = new Socket("127.0.0.1", port)) {
                return s.isConnected();
            } catch (IOException e) {
                return false;
            }
        });
        return server;
    }

    static void needsLoopbackAddresses() {
        try (ServerSocket s = new ServerSocket()) {
            s.bind(new InetSocketAddress(LOW_ID_IP, 0));
        } catch (IOException e) {
            Assumptions.abort("no other loopback address than 127.0.0.1 here: " + e.getMessage());
        }
    }

    /** What of a client is in {@code data}: its ID, IP and port in both byte orders or as text, and its user hash. */
    static List<String> traces(byte[] data, long id, String ip, int port, byte[] userHash) throws IOException {
        List<String> found = new ArrayList<>();
        byte[] address = InetAddress.getByName(ip).getAddress();
        if (contains(data, ByteBuffer.allocate(4).putInt((int) id).array(), true) || containsText(data, "" + id)) found.add("ID");
        if (contains(data, address, true) || containsText(data, ip)) found.add("IP");
        if (contains(data, ByteBuffer.allocate(2).putShort((short) port).array(), true) || containsText(data, "" + port)) {
            found.add("port");
        }
        if (contains(data, userHash, false) || containsText(data, HexFormat.of().formatHex(userHash))) found.add("user hash");
        return found;
    }

    static boolean containsText(byte[] data, String text) {
        return new String(data, StandardCharsets.ISO_8859_1).toLowerCase(java.util.Locale.ROOT).contains(text);
    }

    static boolean contains(byte[] data, byte[] part, boolean reversedToo) {
        for (int i = 0; i + part.length <= data.length; i++) {
            if (Arrays.equals(data, i, i + part.length, part, 0, part.length)) return true;
        }
        if (!reversedToo) return false;
        byte[] reversed = new byte[part.length];
        for (int i = 0; i < part.length; i++) reversed[i] = part[part.length - 1 - i];
        return contains(data, reversed, false);
    }

    /** The eD2K bytes of a relay session, without the 16 random bytes of its own user hash at the start of its login. */
    static byte[] withoutSessionHash(byte[] session) {
        byte[] bytes = session.clone();
        assertEquals(OpCode.LOGIN_REQUEST.value, bytes[5], "a relay session starts with its login");
        Arrays.fill(bytes, 6, 22, (byte) 0);
        return bytes;
    }

    /** HTTP requests as sent, with their gzip bodies uncompressed. */
    static byte[] uncompressed(byte[] http) throws IOException {
        ByteArrayOutputStream plain = new ByteArrayOutputStream();
        int start = 0;
        while (start < http.length) {
            String rest = new String(http, start, http.length - start, StandardCharsets.ISO_8859_1);
            int head = rest.indexOf("\r\n\r\n") + 4;
            assertTrue(head >= 4, "HTTP headers");
            var length = java.util.regex.Pattern.compile("(?i)content-length: (\\d+)").matcher(rest.substring(0, head));
            int body = length.find() ? Integer.parseInt(length.group(1)) : 0;
            plain.write(http, start, head);
            if (body > 0) {
                plain.writeBytes(new GZIPInputStream(new ByteArrayInputStream(http, start + head, body)).readAllBytes());
            }
            start += head + body;
        }
        return plain.toByteArray();
    }

    @ParameterizedTest(name = "NAT traversal {0}")
    @ValueSource(booleans = {false, true})
    void nothingOfALowIdClientOfTheRelayReachesTheRelayServer(boolean nat) throws Exception {
        needsLoopbackAddresses();
        int adminPort = freePort();
        int relayServerPort = freePort();
        Server relayServer = server(relayServerPort, "adminWebPort", "" + adminPort, "relayToken", TOKEN,
                "relayClients", "127.0.0.1");
        Recorder ed2k = open(new Recorder(relayServerPort));
        Recorder http = open(new Recorder(adminPort));
        int relayPort = freePort();
        Server relay = server(relayPort, "relayServer", "127.0.0.1:" + ed2k.port(), "relayFeedPort", "" + http.port(),
                "relayToken", TOKEN, "natCallback", "" + nat, "natHolePunch", "" + nat, "natCallbackCrossServer", "" + nat);
        while (relay.getClientRegistry().allocateLowId() < 0x0A0B0C) {
            // a LowID whose bytes are found nowhere by chance: 1 would be in every count
        }

        Client lowId = open(new Client(relayPort, LOW_ID_IP, LOW_ID_PORT, LOW_ID_HASH, nat ? NAT_CAPS : EMULE_DEFAULT_SRVCAPS));
        assertTrue(lowId.id > 0x0A0B0C && lowId.id <= 0x00FFFFFF, "a LowID: " + lowId.id);
        lowId.send(OpCode.OFFER_FILES, offer());
        lowId.send(OpCode.SEARCH_REQUEST, new SearchTree().keyword("holiday").toBytes());
        lowId.await(OpCode.SEARCH_RESULT);
        for (OpCode request : List.of(OpCode.GET_SOURCES, OpCode.GET_SOURCES_OBFU)) lowId.send(request, getSources());

        FakeEmuleClient listener = open(new FakeEmuleClient(InetAddress.getByName(REQUESTER_IP), REQUESTER_HASH,
                FakeEmuleClient.Crypt.NONE));
        Client requester = open(new Client(relayPort, REQUESTER_IP, listener.port(), REQUESTER_HASH, 0));
        waitFor("the file is not published yet", () -> !relay.getFileIndex().getSources(
                HexFormat.of().formatHex(FILE), null, 10).isEmpty());
        for (boolean obfuscated : new boolean[]{false, true}) {
            requester.send(obfuscated ? OpCode.GET_SOURCES_OBFU : OpCode.GET_SOURCES, getSources());
            assertEquals(List.of(lowId.id), requester.awaitSources(obfuscated), "the relay hands its LowID source out");
        }
        requester.send(OpCode.CALLBACK_REQUEST,
                ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt((int) lowId.id).array());
        lowId.await(OpCode.CALLBACK_REQUESTED);

        // The four source requests and the file went to the relay server
        waitFor("file not posted", () -> relayServer.getFileIndex().contains(HexFormat.of().formatHex(FILE)));
        waitFor("source requests not relayed", () -> ed2k.sent().stream().mapToInt(s -> count(s, getSources())).sum() == 4);
        byte[] posted = uncompressed(join(http.sent()));
        assertTrue(contains(posted, FILE, false), "the posted file is in the recorded bytes");

        for (byte[] session : ed2k.sent()) {
            assertFalse(contains(session, LOW_ID_HASH, false), "user hash of the LowID client");
            assertEquals(List.of(), traces(withoutSessionHash(session), lowId.id, lowId.ip, lowId.port, lowId.userHash),
                    "of the LowID client in an eD2K session");
            assertFalse(contains(session, REQUESTER_HASH, false), "user hash of the requester");
            assertFalse(contains(session, InetAddress.getByName(REQUESTER_IP).getAddress(), true), "IP of the requester");
        }
        assertEquals(List.of(), traces(posted, lowId.id, lowId.ip, lowId.port, lowId.userHash),
                "of the LowID client in the relay feed");
        assertEquals(List.of(), relayServer.getFileIndex().getSources(HexFormat.of().formatHex(FILE), null, 10),
                "the relay server knows the file, never a source of it");
    }

    static int count(byte[] data, byte[] part) {
        int count = 0;
        for (int i = 0; i + part.length <= data.length; i++) {
            if (Arrays.equals(data, i, i + part.length, part, 0, part.length)) count++;
        }
        return count;
    }

    static byte[] join(List<byte[]> parts) {
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        parts.forEach(all::writeBytes);
        return all.toByteArray();
    }

    @ParameterizedTest(name = "NAT traversal {0}")
    @ValueSource(booleans = {false, true})
    void aLowIdOfTheRelayServerNeverReachesTheClientsOfTheRelay(boolean nat) throws Exception {
        needsLoopbackAddresses();
        String on = String.valueOf(nat);
        int relayPort = freePort();
        int relayServerPort = freePort();
        // The relay is one of its peers: its sessions are given every source, LowIDs included
        server(relayServerPort, "serverPeers", "127.0.0.1:" + relayPort, "natCallback", on, "natHolePunch", on,
                "natCallbackCrossServer", on);
        Recorder ed2k = open(new Recorder(relayServerPort));
        server(relayPort, "relayServer", "127.0.0.1:" + ed2k.port(), "natCallback", on, "natHolePunch", on,
                "natCallbackCrossServer", on);
        int caps = nat ? NAT_CAPS : EMULE_DEFAULT_SRVCAPS;

        // The same LowID on both servers: a source on the relay server, a client that shares nothing on the relay
        Client source = open(new Client(relayServerPort, LOW_ID_IP, LOW_ID_PORT, LOW_ID_HASH, caps));
        Client bystander = open(new Client(relayPort, LOW_ID_IP, LOW_ID_PORT + 1, hash("c1c2c3c4c50ec7c8c9cacbcccdce6fd0"), caps));
        assertEquals(source.id, bystander.id, "the first LowID of each server");
        source.send(OpCode.OFFER_FILES, offer());
        FakeEmuleClient highIdListener = open(new FakeEmuleClient(InetAddress.getByName(HIGH_ID_IP), HIGH_ID_HASH,
                FakeEmuleClient.Crypt.NONE));
        Client highId = open(new Client(relayServerPort, HIGH_ID_IP, highIdListener.port(), HIGH_ID_HASH, 0));
        assertEquals(ClientState.ipToLong(InetAddress.getByName(HIGH_ID_IP)), highId.id);
        highId.send(OpCode.OFFER_FILES, offer());
        FakeEmuleClient requesterListener = open(new FakeEmuleClient(InetAddress.getByName(REQUESTER_IP), REQUESTER_HASH,
                FakeEmuleClient.Crypt.NONE));
        waitForSources(relayServerPort, requesterListener.port(), List.of(source.id, highId.id));

        // A HighID requester would be given any LowID of the relay
        Client requester = open(new Client(relayPort, REQUESTER_IP, requesterListener.port(), REQUESTER_HASH, 0));
        for (boolean obfuscated : new boolean[]{false, true}) {
            requester.send(obfuscated ? OpCode.GET_SOURCES_OBFU : OpCode.GET_SOURCES, getSources());
            assertEquals(List.of(), requester.awaitSources(obfuscated), "the relay has no source of its own");
            assertEquals(List.of(highId.id), requester.awaitSources(obfuscated), "the HighID of the relay server only");
        }
        byte[] record = ByteBuffer.allocate(6).order(ByteOrder.LITTLE_ENDIAN).putInt((int) source.id)
                .putShort((short) LOW_ID_PORT).array();
        assertTrue(contains(join(ed2k.received()), record, false), "the relay server did give its LowID source to the relay");
        assertTrue(bystander.received.stream().noneMatch(p -> p.opcode() == OpCode.CALLBACK_REQUESTED.value));
    }

    /** Waits until a HighID client of the server gets these sources. */
    private void waitForSources(int serverPort, int listenPort, List<Long> ids) throws Exception {
        try (Client client = new Client(serverPort, REQUESTER_IP, listenPort, REQUESTER_HASH, 0)) {
            for (int i = 0; i < 100; i++) {
                client.send(OpCode.GET_SOURCES, getSources());
                if (client.awaitSources(false).containsAll(ids)) return;
                Thread.sleep(50);
            }
        }
        fail("sources not published on the relay server");
    }

    @Test
    void aPostedFileHasNoTraceOfItsLowIdPublisher() throws Exception {
        // As PublishHandler hands a file to the index, without any connection: on every system
        ClientState client = new ClientState(InetAddress.getByName("203.0.113.5"), 50000, 0x0A0B0D,
                System.currentTimeMillis(), new AtomicLong(System.currentTimeMillis()));
        client.setListenPort(LOW_ID_PORT);
        client.setUserHash(LOW_ID_HASH);
        FileMetadata file = new FileMetadata(HexFormat.of().formatHex(FILE), "holiday concert.avi", SIZE, "Video");
        file.sources().put(FileIndex.sourceKey(client), client);
        List<byte[]> bodies = new ArrayList<>();
        FileIndex index = new FileIndex(null);
        try (RelayFeed feed = new RelayFeed(() -> true, () -> URI.create("http://192.0.2.1:8080" + RelayFeed.PATH),
                () -> TOKEN, (uri, token, body) -> {
            bodies.add(new GZIPInputStream(new ByteArrayInputStream(body)).readAllBytes());
            return 200;
        }, System::currentTimeMillis, RelayFeed.CAPACITY)) {
            index.setRelayFeed(feed);
            index.addFile(file, FileSource.CLIENT_PUSH);
            assertEquals(RelayFeed.Flush.SENT, feed.flushOnce());
        }
        assertTrue(contains(bodies.getFirst(), FILE, false));
        assertEquals(List.of(), traces(bodies.getFirst(), client.clientId(), "203.0.113.5", LOW_ID_PORT, LOW_ID_HASH));
        assertEquals(List.of("ID", "IP", "port", "user hash"), traces(ByteBuffer.allocate(26)
                        .order(ByteOrder.LITTLE_ENDIAN).putInt((int) client.clientId()).put(client.address().getAddress())
                        .putShort((short) LOW_ID_PORT).put(LOW_ID_HASH).array(),
                client.clientId(), "203.0.113.5", LOW_ID_PORT, LOW_ID_HASH), "each trace would be found");
    }
}
