package org.jemule.network;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.jemule.config.ServerConfig;
import org.jemule.core.ClientFactory;
import org.jemule.core.ClientRegistry;
import org.jemule.core.FileIndex;
import org.jemule.core.event.ClientEvent;
import org.jemule.core.event.EventManager;
import org.jemule.network.handler.ObfuscationHandler;
import org.jemule.protocol.OpCode;
import org.jemule.security.FakeFileDetector;
import org.jemule.security.FloodProtector;
import org.jemule.security.Obfuscation;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The log level of the end of a connection, over real sockets: DEBUG when the client closes between two packets, WARN
 * when it closes in the middle of a packet or of the obfuscation handshake.
 */
@Timeout(20)
class ClientDisconnectLogTest {
    private static final byte[] PARTIAL_HEADER = {Packet.PROTOCOL_ED2K, 5, 0};
    /** A length of 10 (opcode included) and 2 payload bytes only. */
    private static final byte[] TRUNCATED_BODY = {Packet.PROTOCOL_ED2K, 10, 0, 0, 0, OpCode.SEARCH_REQUEST.value, 1, 2};

    private final ServerConfig config = new ServerConfig(4661, 2 * 1024 * 1024, 300, 50, 100, 1000, 100, 200, null,
            null, true, 50f, 10, 60, 300, 120, null, 0);
    private final Logger handlerLog = (Logger) LoggerFactory.getLogger(ClientHandler.class);
    private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
    private final List<ClientEvent> disconnections = new CopyOnWriteArrayList<>();
    private Level previousLevel;

    @BeforeEach
    void captureLog() {
        previousLevel = handlerLog.getLevel();
        handlerLog.setLevel(Level.DEBUG);
        appender.start();
        handlerLog.addAppender(appender);
    }

    @AfterEach
    void releaseLog() {
        handlerLog.detachAppender(appender);
        handlerLog.setLevel(previousLevel);
    }

    private interface Client {
        void talk(InputStream in, OutputStream out) throws Exception;
    }

    /** Runs a handler on a loopback connection until the client, having talked, has closed its side. */
    private void connect(Client client) throws Exception {
        EventManager events = new EventManager();
        events.subscribe(ClientEvent.DISCONNECTED, e -> disconnections.add((ClientEvent) e));
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
             Socket socket = new Socket(listener.getInetAddress(), listener.getLocalPort())) {
            Thread handler = new Thread(new ClientHandler(listener.accept(), config, new ClientRegistry(),
                    new FileIndex(null), new FloodProtector(config.floodMaxRequestsPerSecond()), new FakeFileDetector(),
                    events, new ClientFactory()));
            handler.start();
            client.talk(socket.getInputStream(), socket.getOutputStream());
            socket.shutdownOutput();
            socket.getInputStream().readAllBytes(); // unread bytes would turn the close into a reset
            handler.join();
        }
    }

    private void send(byte[]... parts) throws Exception {
        connect((in, out) -> {
            for (byte[] part : parts) out.write(part);
        });
    }

    /** OP_LOGINREQUEST with the listen port 0, so a LowID without any reachability test. */
    private static byte[] login() throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        new Packet(Packet.PROTOCOL_ED2K, OpCode.LOGIN_REQUEST.value, EmuleTestSupport.loginRequest(
                EmuleTestSupport.hash("00112233445566778899aabbccddeeff"), 0, "client",
                EmuleTestSupport.EMULE_DEFAULT_SRVCAPS)).write(out, false);
        return out.toByteArray();
    }

    /** Marker, g^a and an empty padding. With a = 1, g^a is 2 and the shared secret is the server's g^b. */
    private static byte[] obfuscationHello() {
        byte[] hello = new byte[1 + 96 + 1];
        hello[0] = 0x12;
        hello[96] = 2;
        return hello;
    }

    /** Completes the obfuscation handshake, then sends the packets encrypted. */
    private void sendObfuscated(byte[]... packets) throws Exception {
        connect((in, out) -> {
            out.write(obfuscationHello());
            byte[] secret = in.readNBytes(96);
            Obfuscation.RC4 key = new Obfuscation.RC4(
                    Obfuscation.md5(secret, new byte[]{ObfuscationHandler.MAGICVALUE_REQUESTER}));
            key.crypt(new byte[1024]);
            ByteArrayOutputStream answer = new ByteArrayOutputStream();
            answer.writeBytes(ByteBuffer.allocate(6).order(ByteOrder.LITTLE_ENDIAN)
                    .putInt(ObfuscationHandler.MAGICVALUE_SYNC).array()); // then method 0, padding length 0
            for (byte[] packet : packets) answer.writeBytes(packet);
            byte[] encrypted = answer.toByteArray();
            key.crypt(encrypted);
            out.write(encrypted);
        });
    }

    /** One line at the given level besides the "Client connected" and "Disconnected" INFO lines, and one event. */
    private void assertEnd(Level level, String message, boolean loggedIn) {
        List<ILoggingEvent> lines = List.copyOf(appender.list);
        List<ILoggingEvent> others = lines.stream().filter(e -> e.getLevel() != Level.INFO).toList();
        assertEquals(1, others.size(), lines::toString);
        assertEquals(level, others.get(0).getLevel(), lines::toString);
        assertTrue(others.get(0).getFormattedMessage().contains(message), lines::toString);
        assertEquals(1, lines.stream().filter(e -> e.getFormattedMessage().startsWith("Disconnected: ")).count());

        assertEquals(1, disconnections.size());
        assertEquals("Client disconnected", disconnections.get(0).getMessage());
        assertEquals(loggedIn, !"anonymous".equals(disconnections.get(0).getUsername()));
    }

    @Test
    void cleanCloseOfASessionIsNotAWarning() throws Exception {
        send(login());
        assertEnd(Level.DEBUG, "Client disconnected", true);
    }

    @Test
    void closeInTheMiddleOfAHeaderIsAWarning() throws Exception {
        send(login(), PARTIAL_HEADER);
        assertEnd(Level.WARN, "Incomplete header (received 3 bytes)", true);
    }

    @Test
    void closeInTheMiddleOfABodyIsAWarning() throws Exception {
        send(login(), TRUNCATED_BODY);
        assertEnd(Level.WARN, "Incomplete payload: expected=9 received=2", true);
    }

    @Test
    void connectionClosedWithoutAByteIsNotAWarning() throws Exception {
        send();
        assertEnd(Level.DEBUG, "Connection closed before login", false);
    }

    @Test
    void truncatedFirstPacketIsAWarning() throws Exception {
        send(PARTIAL_HEADER);
        assertEnd(Level.WARN, "Incomplete header (received 3 bytes)", false);
    }

    @Test
    void truncatedLoginIsAWarning() throws Exception {
        send(Arrays.copyOf(login(), 20));
        assertEnd(Level.WARN, "Incomplete payload", false);
    }

    @Test
    void closeInTheObfuscationHandshakeIsAWarning() throws Exception {
        send(Arrays.copyOf(obfuscationHello(), 50));
        assertEnd(Level.WARN, "Obfuscation handshake: incomplete DH value (49 bytes)", false);
    }

    @Test
    void closeInsteadOfTheObfuscationAnswerIsAWarning() throws Exception {
        send(obfuscationHello());
        assertEnd(Level.WARN, "Obfuscation handshake: connection closed", false);
    }

    @Test
    void cleanCloseAfterTheObfuscationHandshakeIsNotAWarning() throws Exception {
        sendObfuscated();
        assertEnd(Level.DEBUG, "Connection closed before login", false);
    }

    @Test
    void cleanCloseOfAnObfuscatedSessionIsNotAWarning() throws Exception {
        sendObfuscated(login());
        assertEnd(Level.DEBUG, "Client disconnected", true);
    }

    @Test
    void closeInTheMiddleOfAnObfuscatedPacketIsAWarning() throws Exception {
        sendObfuscated(login(), PARTIAL_HEADER);
        assertEnd(Level.WARN, "Incomplete header (received 3 bytes)", true);
    }
}
