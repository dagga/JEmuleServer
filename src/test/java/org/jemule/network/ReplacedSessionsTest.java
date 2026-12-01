package org.jemule.network;

import org.jemule.config.ServerConfig;
import org.jemule.core.ClientRegistry;
import org.jemule.core.FileIndex;
import org.jemule.network.handler.LoginHandler;
import org.jemule.protocol.OpCode;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.net.InetAddress;

import static org.junit.jupiter.api.Assertions.*;

/**
 * A client that logs in again from the same IP with the same user hash gave its earlier session up: the server closes
 * it, so that a client forgetting its connections does not pile up sessions. Other servers' sessions are kept.
 */
class ReplacedSessionsTest {
    private static final byte[] HASH = EmuleTestSupport.hash("00112233445566778899aabbccddeeff");
    private static final byte[] OTHER_HASH = EmuleTestSupport.hash("ffeeddccbbaa99887766554433221100");

    private final ServerConfig config = new ServerConfig(4661, 2 * 1024 * 1024, 300, 50, 100, 1000, 5, 200, null,
            null, true, 50f, 10, 60, 300, 120, null, 0);
    private final ClientRegistry registry = new ClientRegistry();
    private final FileIndex index = new FileIndex(null);

    /** Logs a client in through {@link LoginHandler}; listen port 0, so a LowID without any reachability test. */
    private EmuleTestSupport.FakeContext login(String ip, int socketPort, byte[] userHash, String nick,
                                               boolean fromServer) throws Exception {
        var ctx = new EmuleTestSupport.FakeContext(new EmuleTestSupport.DummySocket(InetAddress.getByName(ip), socketPort),
                config, registry, index);
        ctx.setFromServer(fromServer);
        byte[] login = EmuleTestSupport.loginRequest(userHash, 0, nick, EmuleTestSupport.EMULE_DEFAULT_SRVCAPS);
        new LoginHandler().handleLogin(ctx, new Packet(Packet.PROTOCOL_ED2K, OpCode.LOGIN_REQUEST.value, login),
                new ByteArrayOutputStream());
        assertFalse(ctx.isDisconnected(), "the new login is accepted");
        return ctx;
    }

    private EmuleTestSupport.FakeContext login(String ip, int socketPort, byte[] userHash) throws Exception {
        return login(ip, socketPort, userHash, "[DreaMule]dreamule.org", false);
    }

    @Test
    void aNewLoginOfTheSameClientClosesItsEarlierSessions() throws Exception {
        var first = login("213.147.148.122", 60001, HASH);
        var second = login("213.147.148.122", 60002, HASH);
        assertTrue(first.isDisconnected(), "the earlier session is closed");
        assertFalse(second.isDisconnected());

        var third = login("213.147.148.122", 60003, HASH);
        assertTrue(second.isDisconnected());
        assertFalse(third.isDisconnected(), "the latest session stays");
    }

    @Test
    void anotherClientIsNotClosed() throws Exception {
        var behindTheSameNat = login("213.147.148.122", 60001, HASH);
        var sameHashElsewhere = login("198.51.100.20", 60002, HASH);
        login("213.147.148.122", 60003, OTHER_HASH);

        assertFalse(behindTheSameNat.isDisconnected(), "another user hash behind the same IP");
        assertFalse(sameHashElsewhere.isDisconnected(), "the same user hash from another IP");
    }

    @Test
    void anotherServersSessionsAreKept() throws Exception {
        var relay = login("185.213.22.235", 54000, HASH, "JEmuleServer relay", false);
        login("185.213.22.235", 54001, HASH, "JEmuleServer relay", false);
        var update = login("185.213.22.235", 54002, OTHER_HASH, "JEmuleServer", false);
        login("185.213.22.235", 54003, OTHER_HASH, "JEmuleServer", false);
        var peer = login("192.0.2.40", 54004, HASH, "eserver", true);
        login("192.0.2.40", 54005, HASH, "eserver", true);

        assertFalse(relay.isDisconnected(), "the relay sessions share one user hash");
        assertFalse(update.isDisconnected());
        assertFalse(peer.isDisconnected(), "a known eD2K server");
        assertEquals(6, registry.size());
    }

    @Test
    void aBlankUserHashIsNotMatched() throws Exception {
        var first = login("203.0.113.9", 60001, new byte[16]);
        login("203.0.113.9", 60002, new byte[16]);
        assertFalse(first.isDisconnected());
    }
}
