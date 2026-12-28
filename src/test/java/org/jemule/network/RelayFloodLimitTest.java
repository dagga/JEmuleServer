package org.jemule.network;

import org.jemule.core.ClientFactory;
import org.jemule.config.ServerConfig;
import org.jemule.core.ClientRegistry;
import org.jemule.core.FileIndex;
import org.jemule.protocol.OpCode;
import org.jemule.security.FloodProtector;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.*;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

import static org.jemule.network.EmuleTestSupport.*;
import static org.junit.jupiter.api.Assertions.*;

/**
 * A relay sends the requests of all its clients from one address: its sessions are not held to the flood limit of one
 * client, whose packets in excess are dropped without an answer. The other clients of its address still are.
 */
@Timeout(30)
class RelayFloodLimitTest {
    private static final int LIMIT = 5;
    private static final int REQUESTS = 40;

    @TempDir
    Path tempDir;
    private Server server;
    private final FloodProtector flood = new FloodProtector(LIMIT);
    private final List<Socket> sockets = new ArrayList<>();

    private void start(String relayClients) {
        Properties properties = new Properties();
        properties.setProperty("databasePath", tempDir.resolve("db").toString());
        properties.setProperty("ipFilterPath", "");
        properties.setProperty("kadEnabled", "false");
        properties.setProperty("adminPort", "0");
        properties.setProperty("adminWebPort", "0");
        properties.setProperty("publicIp", "127.0.0.1");
        properties.setProperty("relayClients", relayClients);
        server = new Server(ServerConfig.fromProperties(properties), new ClientFactory());
    }

    @AfterEach
    void stop() throws Exception {
        for (Socket socket : sockets) socket.close();
        server.stop();
    }

    /** A connection to a client handler of the server, which runs in its own thread. */
    private Socket connect() throws IOException {
        try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            Socket client = new Socket(listener.getInetAddress(), listener.getLocalPort());
            client.setSoTimeout(1500);
            Socket accepted = listener.accept();
            sockets.add(client);
            sockets.add(accepted);
            Thread.ofVirtual().start(new ClientHandler(accepted, server.configSnapshot(), new ClientRegistry(),
                    new FileIndex(null), flood, null, null, new ClientFactory(), server));
            return client;
        }
    }

    /** Logs in under {@code nick}, sends the requests at once and counts those answered. */
    private int answered(String nick) throws IOException {
        Socket client = connect();
        // Port 1: nothing answers the HighID test of an ordinary client
        new Packet(Packet.PROTOCOL_ED2K, OpCode.LOGIN_REQUEST.value, loginRequest(
                hash("00112233445566778899aabbccddeeff"), 1, nick, LowIdCompatibilityTest.PLAIN_SRVCAPS))
                .write(client.getOutputStream(), false);
        for (int i = 0; i < REQUESTS; i++) {
            new Packet(Packet.PROTOCOL_ED2K, OpCode.GET_SERVER_LIST.value, new byte[0])
                    .write(client.getOutputStream(), false);
        }
        int answers = 0;
        try {
            while (answers < REQUESTS) {
                if (Packet.read(client.getInputStream(), 1 << 20).opcode() == OpCode.SERVER_LIST.value) answers++;
            }
        } catch (SocketTimeoutException e) {
            // No more answers
        }
        return answers;
    }

    private void useUpTheLimit() {
        while (flood.allow(InetAddress.getLoopbackAddress())) Thread.onSpinWait();
    }

    @Test
    void everyRequestOfARelayIsAnswered() throws Exception {
        start("127.0.0.1");
        assertEquals(REQUESTS, answered(ServerRelay.CLIENT_NAME));
    }

    @Test
    void anotherClientOfTheRelaysAddressIsLimited() throws Exception {
        start("127.0.0.1");
        int answers = answered("[eMule] user");
        assertTrue(answers > 0 && answers < REQUESTS, answers + " answers");
    }

    @Test
    void theRelaysNameFromAnotherAddressIsLimited() throws Exception {
        start("192.0.2.1");
        int answers = answered(ServerRelay.CLIENT_NAME);
        assertTrue(answers > 0 && answers < REQUESTS, answers + " answers");
    }

    @Test
    void aRelayConnectsWhenTheLimitIsReached() throws Exception {
        start("127.0.0.1");
        useUpTheLimit();
        assertEquals(REQUESTS, answered(ServerRelay.CLIENT_NAME));
    }

    @Test
    void anotherAddressIsRefusedWhenTheLimitIsReached() throws Exception {
        start("192.0.2.1");
        useUpTheLimit();
        assertThrows(IOException.class, () -> answered(ServerRelay.CLIENT_NAME));
    }
}
