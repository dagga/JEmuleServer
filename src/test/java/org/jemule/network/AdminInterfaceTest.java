package org.jemule.network;

import org.jemule.core.ClientRegistry;
import org.jemule.core.FileIndex;
import org.jemule.security.FakeFileDetector;
import org.jemule.security.IPFilter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

public class AdminInterfaceTest {
    private Server server;
    private ClientRegistry registry;
    private FileIndex fileIndex;
    private IPFilter ipFilter;
    private FakeFileDetector fakeFileDetector;
    private AdminInterface admin;
    private final ByteArrayOutputStream outContent = new ByteArrayOutputStream();

    @BeforeEach
    void setUp() {
        server = mock(Server.class);
        registry = mock(ClientRegistry.class);
        fileIndex = mock(FileIndex.class);
        ipFilter = mock(IPFilter.class);
        fakeFileDetector = mock(FakeFileDetector.class);
        admin = new AdminInterface(server, registry, fileIndex, ipFilter, fakeFileDetector);
        System.setOut(new PrintStream(outContent));
    }

    @Test
    void testHelpCommand() {
        admin.handleCommand("help");
        assertTrue(outContent.toString().contains("Available commands"));
    }

    @Test
    void theNatCommandShowsTheCounters() {
        org.jemule.network.natt.NatCallbackService nat = new org.jemule.network.natt.NatCallbackService(() -> true,
                System::currentTimeMillis, new org.jemule.network.natt.NatCallbackService.Transport() {
                    @Override public void sendTcp(long clientId, Packet packet) { }
                    @Override public void sendUdp(java.net.DatagramSocket socket,
                                                  org.jemule.network.natt.UdpEndpoint to, byte[] datagram) { }
                });
        org.mockito.Mockito.when(server.getNatCallbackService()).thenReturn(nat);
        admin.handleCommand("nat");
        String out = outContent.toString();
        assertTrue(out.contains("NAT traversal"), out);
        assertTrue(out.contains("Options: callback on"), out);
        assertTrue(out.contains("Sessions: 0 (0 with 0x1000, 0 with a fresh IPv6 endpoint)"), out);
        assertTrue(out.contains("0x9F keepalives: 0 accepted, 0 ignored; proofs none"), out);
        assertEquals("forwarded_tcp 2, bridge 1", AdminInterface.counts(new java.util.LinkedHashMap<>(
                java.util.Map.of("forwarded_tcp", 2L)) {{ put("short", 0L); put("bridge", 1L); }}));
    }

    @Test
    void testStatusCommand() {
        admin.handleCommand("status");
        assertTrue(outContent.toString().contains("Server Status"));
        assertTrue(outContent.toString().contains("Uptime"));
    }

    @Test
    void testBanCommand() {
        org.mockito.Mockito.when(fakeFileDetector.ban("Spam File.avi", "Admin console")).thenReturn("spam file.avi");
        org.mockito.Mockito.when(fileIndex.removeFilesNamed("spam file.avi")).thenReturn(2);
        admin.handleCommand("ban Spam File.avi");
        verify(fakeFileDetector).ban("Spam File.avi", "Admin console");
        verify(fileIndex).removeFilesNamed("spam file.avi");
        assertTrue(outContent.toString().contains("Name 'spam file.avi' banned; 2 file(s) removed"), outContent.toString());
    }

    @Test
    void serversBanUnbanAndBansCommands() {
        org.jemule.security.ServerBans bans = new org.jemule.security.ServerBans();
        org.mockito.Mockito.when(server.getServerBans()).thenReturn(bans);
        org.mockito.Mockito.when(server.banServer(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any()))
                .thenAnswer(call -> bans.ban(call.getArgument(0), call.getArgument(1), 0));
        org.mockito.Mockito.when(server.unbanServer(org.mockito.ArgumentMatchers.any()))
                .thenAnswer(call -> bans.unban(call.getArgument(0)));

        admin.handleCommand("servers ban 192.0.2.10 fake files here");
        verify(server).banServer(org.jemule.security.ServerBans.parse("192.0.2.10"), "fake files here");
        assertTrue(outContent.toString().contains("Server 192.0.2.10 banned (all ports)."), outContent.toString());

        admin.handleCommand("servers bans");
        assertTrue(outContent.toString().contains("192.0.2.10") && outContent.toString().contains("(fake files here)"),
                outContent.toString());

        admin.handleCommand("servers ban example.org");
        assertTrue(outContent.toString().contains("Usage: servers ban <IPv4 address> [reason]"), outContent.toString());

        admin.handleCommand("servers unban 192.0.2.10");
        assertTrue(outContent.toString().contains("Server 192.0.2.10 no longer banned."), outContent.toString());
        admin.handleCommand("servers unban 192.0.2.10");
        assertTrue(outContent.toString().contains("Server 192.0.2.10 was not banned."), outContent.toString());
    }

    @Test
    void testBanWithoutName() {
        admin.handleCommand("ban   ");
        verifyNoInteractions(fakeFileDetector, fileIndex);
        assertTrue(outContent.toString().contains("Usage: ban <file name>"));
    }

    @Test
    void testStopCommand() {
        admin.handleCommand("stop");
        verify(server).stop();
        assertTrue(outContent.toString().contains("Stopping server"));
    }

    @Test
    void remoteSessionAnswersOnItsOwnStreamAndQuitEndsOnlyTheSession() throws Exception {
        ByteArrayOutputStream remote = new ByteArrayOutputStream();
        AdminInterface session = new AdminInterface(admin, new PrintStream(remote, true));
        int lines = session.session(new java.io.BufferedReader(new java.io.StringReader("help\nquit\nstatus\n")), true);

        assertEquals(2, lines, "quit ends the session");
        assertTrue(remote.toString().contains("Available commands"));
        assertFalse(outContent.toString().contains("Available commands"), "nothing is written on the console");
        verifyNoInteractions(server);
    }

    @Test
    void stopInARemoteSessionStopsTheServer() throws Exception {
        AdminInterface session = new AdminInterface(admin, new PrintStream(new ByteArrayOutputStream(), true));
        session.session(new java.io.BufferedReader(new java.io.StringReader("stop\n")), true);
        verify(server).stop();
    }

    private static org.jemule.kad.KadNode startedKadNode() throws Exception {
        int port;
        try (java.net.DatagramSocket s = new java.net.DatagramSocket(0)) {
            port = s.getLocalPort();
        }
        org.jemule.kad.KadNode node = new org.jemule.kad.KadNode(
                new org.jemule.config.KadConfig(true, port, true, 500, true, 4, true, 1), 4661, null, null,
                org.jemule.security.ChildAbuseFilter.defaults(), new FakeFileDetector());
        node.start();
        return node;
    }

    @Test
    void kadCommandsReportADisabledNode() {
        admin.handleCommand("kad status");
        assertTrue(outContent.toString().contains("Kademlia is disabled"));
    }

    @Test
    void kadStatusShowsStatusPortAndContacts() throws Exception {
        try (org.jemule.kad.KadNode node = startedKadNode()) {
            org.mockito.Mockito.when(server.getKadNode()).thenReturn(node);
            admin.handleCommand("kad status");
            String out = outContent.toString();
            assertTrue(out.contains("Kademlia Status"), out);
            assertTrue(out.contains("Status: DISCONNECTED"), out);
            assertTrue(out.contains("UDP Port: " + node.getUdpPort()), out);
            assertTrue(out.contains("Contacts: 0 / 500"), out);
            assertTrue(out.contains(node.localId().toHexString().toUpperCase()), out);

            outContent.reset();
            admin.handleCommand("kad");
            assertTrue(outContent.toString().contains("Kademlia Status"), "'kad' alone shows the status");
        }
    }

    @Test
    void kadContactsListsAtMostTwentyContacts() throws Exception {
        try (org.jemule.kad.KadNode node = startedKadNode()) {
            org.mockito.Mockito.when(server.getKadNode()).thenReturn(node);
            org.jemule.kad.KadRoutingTable table = node.getRoutingTable();
            for (int i = 0; i < 25; i++) {
                table.addOrUpdate(new org.jemule.kad.KadContact(table.generateRandomIdForBucket(i % 100 + 1),
                        java.net.InetAddress.getByName("10.0.0." + (i + 1)), 4672));
            }
            int total = table.size();
            admin.handleCommand("kad contacts");
            String out = outContent.toString();
            assertTrue(out.contains("Kademlia Contacts (" + total + ")"), out);
            assertEquals(AdminInterface.MAX_LISTED_KAD_CONTACTS, out.split(":4672 ", -1).length - 1, out);
            assertTrue(out.contains("ALIVE"), out);
            assertTrue(out.contains("... and " + (total - AdminInterface.MAX_LISTED_KAD_CONTACTS) + " more"), out);
        }
    }

    @Test
    void kadBootstrapValidatesItsArgumentsAndSendsTheRequest() throws Exception {
        try (org.jemule.kad.KadNode node = startedKadNode()) {
            org.mockito.Mockito.when(server.getKadNode()).thenReturn(node);

            admin.handleCommand("kad bootstrap 127.0.0.1");
            assertTrue(outContent.toString().contains("Usage: kad bootstrap <ip> <port>"));

            outContent.reset();
            admin.handleCommand("kad bootstrap 127.0.0.1 70000");
            assertTrue(outContent.toString().contains("Error: Port"));

            outContent.reset();
            long before = node.getBootstrapManager().getBootstrapAttempts();
            admin.handleCommand("kad bootstrap 127.0.0.1 4672");
            assertTrue(outContent.toString().contains("Bootstrap request sent to 127.0.0.1:4672"), outContent.toString());
            assertEquals(before + 1, node.getBootstrapManager().getBootstrapAttempts());
        }
    }

    @Test
    void kadStatsShowsTheCounters() throws Exception {
        try (org.jemule.kad.KadNode node = startedKadNode()) {
            org.mockito.Mockito.when(server.getKadNode()).thenReturn(node);
            admin.handleCommand("kad stats");
            String out = outContent.toString();
            assertTrue(out.contains("Searches forked: 0"), out);
            assertTrue(out.contains("Results received: 0"), out);
            assertTrue(out.contains("Files ingested: 0"), out);

            outContent.reset();
            admin.handleCommand("kad unknown");
            assertTrue(outContent.toString().contains("Usage: kad"));
        }
    }

    @Test
    void helpListsTheKadCommands() {
        admin.handleCommand("help");
        String out = outContent.toString();
        assertTrue(out.contains("kad status") && out.contains("kad contacts")
                && out.contains("kad bootstrap") && out.contains("kad stats"), out);
    }

    @Test
    void eventsCommandShowsTheCounters() {
        org.jemule.core.event.EventStatistics stats = new org.jemule.core.event.EventStatistics();
        stats.accept(new org.jemule.core.event.FileEvent(org.jemule.core.event.FileEvent.SEARCHED, "q", "", "search"));
        org.mockito.Mockito.when(server.getEventStatistics()).thenReturn(stats);
        admin.handleCommand("events");
        assertTrue(outContent.toString().matches("(?s).*FILE_SEARCHED\\s+1\\s+1.*"), outContent.toString());
    }

    @Test
    void clientsCommandSearchesNicknameIpAndId() throws Exception {
        var alice = new org.jemule.core.ClientState(java.net.InetAddress.getByName("192.0.2.9"), 4662, 12345,
                System.currentTimeMillis(), new java.util.concurrent.atomic.AtomicLong(System.currentTimeMillis()));
        alice.setNickname("Alice");
        var bob = new org.jemule.core.ClientState(java.net.InetAddress.getByName("192.0.2.10"), 4662, 67890,
                System.currentTimeMillis(), new java.util.concurrent.atomic.AtomicLong(System.currentTimeMillis()));
        bob.setNickname("Bob");
        org.mockito.Mockito.when(registry.getAllClients()).thenReturn(java.util.List.of(alice, bob));

        admin.handleCommand("clients alice");

        assertTrue(outContent.toString().contains("Alice"), outContent.toString());
        assertFalse(outContent.toString().contains("Bob"), outContent.toString());
    }

    @Test
    void settingsCommandShowsAdminConfiguration() {
        org.jemule.config.ServerConfig config = org.jemule.config.ServerConfig.DEFAULT
                .withAdminPort(4670)
                .withAdminWebPort(8080)
                .withAdminBindAddress("0.0.0.0")
                .withAdminAllowedIps("127.0.0.1,192.168.1.0/24")
                .withAdminAllowedMacs("00:11:22:33:44:55");
        org.mockito.Mockito.when(server.getConfig()).thenReturn(config);

        admin.handleCommand("settings");
        String out = outContent.toString();
        assertTrue(out.contains("Admin console port: 4670"), out);
        assertTrue(out.contains("Admin web port: 8080"), out);
        assertTrue(out.contains("Admin bind address: 0.0.0.0"), out);
        assertTrue(out.contains("Admin allowed IPs: 127.0.0.1,192.168.1.0/24"), out);
        assertTrue(out.contains("Admin allowed MACs: 00:11:22:33:44:55"), out);
    }

    @Test
    void settingsCommandCanToggleFakeFileHeuristics() {
        admin.handleCommand("settings fakeFileDetectionEnabled off");

        verify(fakeFileDetector).setEnabled(false);
        assertTrue(outContent.toString().contains("Fake-file detection disabled."));
    }

    @Test
    void settingsCommandChangesAConfigurationParameter() {
        org.mockito.Mockito.when(server.updateConfig(java.util.Map.of("maxUsers", "250")))
                .thenReturn(org.jemule.config.ConfigApplyResult.builder().applied("maxUsers").build());

        admin.handleCommand("settings maxUsers 250");

        verify(server).updateConfig(java.util.Map.of("maxUsers", "250"));
        assertTrue(outContent.toString().contains("Applied: maxUsers"), outContent.toString());
    }

    @Test
    void settingsCommandKeepsTheSpacesOfAServerName() {
        java.util.Map<String, String> change = java.util.Map.of("serverName", "My eD2K server (no pedo)");
        org.mockito.Mockito.when(server.updateConfig(change))
                .thenReturn(org.jemule.config.ConfigApplyResult.builder().applied("serverName").build());

        admin.handleCommand("settings serverName My eD2K server (no pedo)");

        verify(server).updateConfig(change);
        assertTrue(outContent.toString().contains("Applied: serverName"), outContent.toString());
    }

    @Test
    void settingsCommandReportsAnInvalidValue() {
        org.mockito.Mockito.when(server.updateConfig(java.util.Map.of("maxUsers", "-1")))
                .thenReturn(org.jemule.config.ConfigApplyResult.builder()
                        .error("maxUsers must be between 1 and 1000000000, got -1").build());

        admin.handleCommand("settings maxUsers -1");

        assertTrue(outContent.toString().contains("Error: maxUsers must be between"), outContent.toString());
    }

    @Test
    void settingsReloadAppliesTheConfigurationFile() {
        org.mockito.Mockito.when(server.reloadConfig())
                .thenReturn(org.jemule.config.ConfigApplyResult.builder()
                        .applied("maxUsers").deferred("port").build());

        admin.handleCommand("settings reload");

        verify(server).reloadConfig();
        assertTrue(outContent.toString().contains("Applied: maxUsers"), outContent.toString());
        assertTrue(outContent.toString().contains("Restart required: port"), outContent.toString());
    }

    @Test
    void kickDisconnectsAClientByIdentifier() {
        org.mockito.Mockito.when(server.kickClient("12345")).thenReturn(true);

        admin.handleCommand("kick 12345");

        verify(server).kickClient("12345");
        assertTrue(outContent.toString().contains("Client 12345 disconnected."), outContent.toString());
    }

    @Test
    void kickDisconnectsEveryClientOfAnIpAddress() {
        org.mockito.Mockito.when(server.kickIp("192.0.2.10")).thenReturn(2);

        admin.handleCommand("kick 192.0.2.10");

        verify(server).kickIp("192.0.2.10");
        assertTrue(outContent.toString().contains("2 client(s) disconnected."), outContent.toString());
    }

    @Test
    void filesPurgePrefixRemovesTheFilesOfAHashPrefix() {
        org.mockito.Mockito.when(fileIndex.removeFilesWithHashPrefix("ed2b01120000")).thenReturn(2136);
        admin.handleCommand("files purge-prefix ED2B01120000");
        verify(fileIndex).removeFilesWithHashPrefix("ed2b01120000");
        assertTrue(outContent.toString().contains("2136 file(s) with the hash prefix ED2B01120000 removed"),
                outContent.toString());

        admin.handleCommand("files purge-prefix ED2B");
        assertTrue(outContent.toString().contains("6 to 32 hexadecimal digits"), outContent.toString());
        admin.handleCommand("files");
        assertTrue(outContent.toString().contains("Banned hash prefixes: none"), outContent.toString());
        verify(fileIndex, org.mockito.Mockito.times(1)).removeFilesWithHashPrefix(org.mockito.ArgumentMatchers.any());
    }

    @Test
    void unbanRemovesABannedName() {
        org.mockito.Mockito.when(fakeFileDetector.unban("Spam File.avi")).thenReturn(true);

        admin.handleCommand("unban Spam File.avi");

        verify(fakeFileDetector).unban("Spam File.avi");
        assertTrue(outContent.toString().contains("Name 'spam file.avi' no longer banned"), outContent.toString());
    }
}
