package org.jemule.network;

import org.jemule.config.ServerConfig;
import org.jemule.core.ClientFactory;
import org.jemule.core.ClientRegistry;
import org.jemule.core.FileIndex;
import org.jemule.network.handler.LoginHandler;
import org.jemule.protocol.OpCode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Properties;

import static org.jemule.network.EmuleTestSupport.*;
import static org.junit.jupiter.api.Assertions.*;

/**
 * #142: the sessions of a relay get a LowID without the HighID test, recognised by an address of relayClients and the
 * relay's name together. The client here answers the test, so that a HighID or a connection shows that it was made.
 */
@Timeout(30)
class RelayLoginTest {
    private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();
    private static final byte[] HASH = hash("00112233445566778899aabbccddeeff");
    private static final long HIGH_ID = 0x0100007FL;
    private static final String RELAY = ServerRelay.CLIENT_NAME;

    @TempDir
    Path tempDir;
    private Server server;
    private FakeEmuleClient client;
    private final ClientRegistry registry = new ClientRegistry();

    @BeforeEach
    void start() throws Exception {
        Properties properties = new Properties();
        properties.setProperty("databasePath", tempDir.resolve("db").toString());
        properties.setProperty("ipFilterPath", "");
        properties.setProperty("kadEnabled", "false");
        properties.setProperty("adminPort", "0");
        properties.setProperty("adminWebPort", "0");
        properties.setProperty("publicIp", "127.0.0.1");
        server = new Server(ServerConfig.fromProperties(properties), new ClientFactory());
        client = new FakeEmuleClient(LOOPBACK, HASH, FakeEmuleClient.Crypt.NONE);
    }

    @AfterEach
    void stop() throws Exception {
        client.close();
        server.stop();
    }

    /** Logs in from 127.0.0.1 with the given name, and returns the ID assigned. */
    private long login(String nick) throws Exception {
        FakeContext ctx = new FakeContext(new DummySocket(LOOPBACK, 51000), server.configSnapshot(), registry,
                new FileIndex(null)) {
            @Override public Server getServer() { return server; }
        };
        new LoginHandler().handleLogin(ctx, new Packet(Packet.PROTOCOL_ED2K, OpCode.LOGIN_REQUEST.value,
                loginRequest(HASH, client.port(), nick, LowIdCompatibilityTest.PLAIN_SRVCAPS)), new ByteArrayOutputStream());
        assertFalse(ctx.isDisconnected());
        return ctx.getState().clientId();
    }

    private void relayClients(String value) {
        assertTrue(server.updateConfig(Map.of("relayClients", value)).applied().contains("relayClients"));
    }

    private void assertSkipped(long id) {
        assertTrue(id > 0 && id < 0x01000000, "LowID expected: " + id);
        assertEquals(List.of(), client.connections(), "no HighID test");
    }

    private void assertTested(long id) {
        assertEquals(HIGH_ID, id);
        assertEquals(List.of("plain"), client.connections(), "the HighID test was made");
    }

    @Test
    void aRelaySessionFromRelayClientsIsNotTested() throws Exception {
        relayClients("192.0.2.1, 127.0.0.1");
        assertSkipped(login(RELAY));
        assertEquals(1, registry.lowIdCount());
    }

    @Test
    void aRelaySessionFromABlockOfRelayClientsIsNotTested() throws Exception {
        relayClients("127.0.0.0/24");
        assertSkipped(login(RELAY));
    }

    @Test
    void anotherClientBehindARelaysAddressIsTested() throws Exception {
        relayClients("127.0.0.1");
        assertTested(login("[eMule] user"));
    }

    @Test
    void theRelaysNameFromAnotherAddressIsTested() throws Exception {
        relayClients("192.0.2.1");
        assertTested(login(RELAY));
    }

    @Test
    void withoutRelayClientsTheRelaysNameIsTested() throws Exception {
        assertEquals("", server.configSnapshot().relayFeed().clients());
        assertTested(login(RELAY));
    }

    @Test
    void aChangeOfRelayClientsAppliesToTheNextLogin() throws Exception {
        relayClients("127.0.0.1");
        assertSkipped(login(RELAY));
        relayClients("");
        assertTested(login(RELAY));
    }
}
