package org.jemule.network;

import org.jemule.config.ServerConfig;
import org.jemule.core.ClientFactory;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Field;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class UdpResponderLoopTest {

    private static Server newServer() {
        ServerConfig config = new ServerConfig(
                14662, 1000000, 300, 50, 50000, 100000, 100, 200,
                null, null, false, 50f, 10, 60, 1800, 120, null
        );
        return new Server(config, new ClientFactory());
    }

    private static byte[] statRequest(int challenge) {
        return ByteBuffer.allocate(6)
                .order(ByteOrder.LITTLE_ENDIAN)
                .put(Packet.PROTOCOL_ED2K)
                .put((byte) 0x96) // OP_GLOBSERVSTATREQ
                .putInt(challenge)
                .array();
    }

    private static void stopServer(Server server) throws Exception {
        Field running = Server.class.getDeclaredField("running");
        running.setAccessible(true);
        running.setBoolean(server, false);
    }

    @Test
    void failedSendDoesNotStopUdpLoop() throws Exception {
        Server server = newServer();
        InetAddress client = InetAddress.getByName("127.0.0.1");

        Deque<byte[]> incoming = new ArrayDeque<>();
        incoming.add(statRequest(0x11112222));
        incoming.add(statRequest(0x33334444));

        List<DatagramPacket> sent = new ArrayList<>();
        try (DatagramSocket socket = new DatagramSocket(0) {
            int sends = 0;

            @Override
            public void receive(DatagramPacket p) throws IOException {
                byte[] next = incoming.poll();
                if (next == null) {
                    try {
                        stopServer(server);
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                    throw new java.net.SocketTimeoutException("done");
                }
                System.arraycopy(next, 0, p.getData(), 0, next.length);
                p.setLength(next.length);
                p.setAddress(client);
                p.setPort(40000 + incoming.size());
            }

            @Override
            public void send(DatagramPacket p) throws IOException {
                sends++;
                if (sends == 1) {
                    throw new IOException("simulated send failure");
                }
                sent.add(new DatagramPacket(p.getData().clone(), p.getLength(), p.getAddress(), p.getPort()));
            }
        }) {
            server.runUdpLoop(socket);
        }

        assertEquals(1, sent.size(), "Expected the second packet to be answered immediately after the failed send");
        ByteBuffer reply = ByteBuffer.wrap(sent.get(0).getData(), 0, sent.get(0).getLength())
                .order(ByteOrder.LITTLE_ENDIAN);
        assertEquals(Packet.PROTOCOL_ED2K, reply.get());
        assertEquals((byte) 0x97, reply.get()); // OP_GLOBSERVSTATRES
        assertEquals(0x33334444, reply.getInt());
    }

    @Test
    void receiveFailureStillPropagates() throws Exception {
        Server server = newServer();
        try (DatagramSocket socket = new DatagramSocket(0) {
            @Override
            public void receive(DatagramPacket p) throws IOException {
                throw new IOException("simulated socket failure");
            }
        }) {
            assertThrows(IOException.class, () -> server.runUdpLoop(socket));
        }
    }
}
