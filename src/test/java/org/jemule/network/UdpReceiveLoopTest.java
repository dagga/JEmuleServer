package org.jemule.network;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The receive loop of a UDP port (#161): one datagram that cannot be answered or handled must not cost the other
 * clients the port, which used to be closed and bound again only 5 s later.
 */
class UdpReceiveLoopTest {

    private static final byte UNANSWERABLE = 1;
    private static final byte BROKEN = 2;
    private static final byte ECHO = 3;

    private final AtomicBoolean running = new AtomicBoolean(true);
    private DatagramSocket server;
    private DatagramSocket client;
    private CompletableFuture<Void> loop;

    @BeforeEach
    void start() throws Exception {
        InetAddress loopback = InetAddress.getLoopbackAddress();
        server = new DatagramSocket(0, loopback);
        server.setSoTimeout(100);
        client = new DatagramSocket(0, loopback);
        client.setSoTimeout(3000);
        loop = CompletableFuture.runAsync(() -> {
            try {
                Server.serveUdp(server, running::get, this::handle);
            } catch (Exception e) {
                throw new java.util.concurrent.CompletionException(e);
            }
        });
    }

    @AfterEach
    void stop() {
        running.set(false);
        client.close();
        server.close();
    }

    private void handle(DatagramPacket p) throws java.io.IOException {
        switch (p.getData()[0]) {
            // The system refuses this send with a SocketException
            case UNANSWERABLE -> server.send(new DatagramPacket(new byte[]{0}, 1, p.getAddress(), 0));
            case BROKEN -> throw new IllegalStateException("malformed packet");
            default -> server.send(new DatagramPacket(p.getData(), p.getLength(), p.getSocketAddress()));
        }
    }

    private void send(byte kind) throws Exception {
        client.send(new DatagramPacket(new byte[]{kind}, 1, server.getLocalSocketAddress()));
    }

    private void assertStillAnswers() throws Exception {
        send(ECHO);
        DatagramPacket answer = new DatagramPacket(new byte[16], 16);
        client.receive(answer);
        assertEquals(ECHO, answer.getData()[0]);
        assertFalse(loop.isDone());
    }

    @Test
    void aFailedAnswerDoesNotEndTheLoop() throws Exception {
        send(UNANSWERABLE);
        assertStillAnswers();
    }

    @Test
    void aPacketThatCannotBeHandledDoesNotEndTheLoop() throws Exception {
        send(BROKEN);
        assertStillAnswers();
    }

    @Test
    void theLoopEndsWhenTheServerStops() throws Exception {
        assertStillAnswers();
        running.set(false);
        loop.get(3, TimeUnit.SECONDS);
    }

    @Test
    void aFailureOfTheSocketItselfReachesTheCaller() throws Exception {
        assertStillAnswers();
        server.close();
        ExecutionException e = assertThrows(ExecutionException.class, () -> loop.get(3, TimeUnit.SECONDS));
        assertInstanceOf(java.io.IOException.class, e.getCause());
    }
}
