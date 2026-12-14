package org.jemule.core;

import org.jemule.network.Packet;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

public class ClientRegistry {
    private final ConcurrentHashMap<Integer, ClientState> connections = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<Integer, Consumer<Packet>> messengers = new ConcurrentHashMap<>();
    /** Closes a connection from another thread: see {@link #closeReplacedSessions}. */
    private final ConcurrentHashMap<Integer, Runnable> closers = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<Long, Set<Integer>> clientIdIndex = new ConcurrentHashMap<>();
    /** The clients refused by nickname or for publishing made-up hashes (not the IP filter). */
    private final ClientBans clientBans = new ClientBans();

    /** The clients refused by nickname or for publishing made-up hashes. */
    public ClientBans clientBans() {
        return clientBans;
    }

    /** Highest LowID: IDs below 2^24 are LowIDs for eMule (IsLowID). */
    static final long MAX_LOW_ID = 0x00FFFFFFL;
    private final java.util.concurrent.atomic.AtomicLong nextLowId = new java.util.concurrent.atomic.AtomicLong(1);

    /**
     * Allocates a LowID (1 .. 2^24-1) that is not used by a connected client. LowIDs are unique on this server;
     * other clients reach a LowID client through OP_CALLBACKREQUEST.
     */
    public long allocateLowId() {
        return allocateLowId(LowIdParity.ANY);
    }

    /**
     * LowID parity: with the Lugdunum NAT callback on, a client that opted in gets an odd LowID and every other client
     * an even one, so that a peer knows from a source's ID alone whether a callback is worth asking for (aMule master
     * a6d6290be0, docs/NAT_T_Protocol.md, "Lugdunum NAT callback").
     */
    public enum LowIdParity {
        ANY, ODD, EVEN;

        boolean accepts(long id) {
            return this == ANY || ((id & 1) == 1) == (this == ODD);
        }
    }

    /** Same as {@link #allocateLowId()}, with a LowID of the given parity. */
    public long allocateLowId(LowIdParity parity) {
        for (long tries = 0; tries < MAX_LOW_ID; tries++) {
            long id = nextLowId.getAndUpdate(v -> v >= MAX_LOW_ID ? 1 : v + 1);
            if (parity.accepts(id) && !clientIdIndex.containsKey(id)) return id;
        }
        throw new IllegalStateException("No LowID available");
    }

    public void add(ClientState s, Consumer<Packet> messenger) {
        add(s, messenger, null);
    }

    /**
     * Registers a logged-in client.
     *
     * @param closer closes the client's connection from another thread, for {@link #closeReplacedSessions}; null
     *               when it cannot be closed that way
     */
    public void add(ClientState s, Consumer<Packet> messenger, Runnable closer) {
        connections.put(s.connectionId(), s);
        if (messenger != null) messengers.put(s.connectionId(), messenger);
        if (closer != null) closers.put(s.connectionId(), closer);
        clientIdIndex.computeIfAbsent(s.clientId(), k -> ConcurrentHashMap.newKeySet()).add(s.connectionId());
    }

    /**
     * Closes the earlier sessions of the client that logs in with {@code fresh}: the sessions from the same IP with
     * the same user hash. An eMule client has one connection to its server, so a new login means that it gave the
     * old one up; a client behind a NAT that forgets its connections would otherwise pile up sessions that the
     * server keeps open (its heartbeats are still acknowledged) until the client's host goes offline.
     *
     * @return the number of sessions closed; each one leaves the registry when its connection thread ends
     */
    public int closeReplacedSessions(ClientState fresh) {
        if (isBlank(fresh.userHash())) return 0;
        int closed = 0;
        for (ClientState old : connections.values()) {
            if (old.connectionId() == fresh.connectionId() || !old.address().equals(fresh.address())
                    || !java.util.Arrays.equals(old.userHash(), fresh.userHash())) {
                continue;
            }
            Runnable closer = closers.remove(old.connectionId());
            if (closer != null) {
                closer.run();
                closed++;
            }
        }
        return closed;
    }

    private static boolean isBlank(byte[] hash) {
        for (byte b : hash) {
            if (b != 0) return false;
        }
        return true;
    }

    public void remove(ClientState s) {
        connections.remove(s.connectionId());
        messengers.remove(s.connectionId());
        closers.remove(s.connectionId());
        Set<Integer> set = clientIdIndex.get(s.clientId());
        if (set != null) {
            set.remove(s.connectionId());
            if (set.isEmpty()) clientIdIndex.remove(s.clientId());
        }
    }

    /** Whether {@code s} is still a registered connection: false once it closed or was replaced. */
    public boolean isConnected(ClientState s) {
        return s != null && connections.get(s.connectionId()) == s;
    }

    public ClientState get(long clientId) {
        Set<Integer> set = clientIdIndex.get(clientId);
        if (set == null || set.isEmpty()) return null;
        for (Integer connId : set) {
            ClientState cs = connections.get(connId);
            if (cs != null) return cs;
        }
        return null;
    }

    public void sendTo(long targetId, Packet p) {
        Set<Integer> connIds = clientIdIndex.get(targetId);
        if (connIds == null) return;
        for (Integer connId : connIds) {
            Consumer<Packet> messenger = messengers.get(connId);
            if (messenger != null) messenger.accept(p);
        }
    }

    /** Sends {@code p} to one connection, if it is still open. @return false if it is closed. */
    public boolean sendToConnection(int connectionId, Packet p) {
        Consumer<Packet> messenger = messengers.get(connectionId);
        if (messenger == null) return false;
        messenger.accept(p);
        return true;
    }

    public int size() {
        return connections.size();
    }

    public int lowIdCount() {
        return (int) connections.values().stream().filter(c -> !c.isHighId()).count();
    }

    public Iterable<ClientState> getAllClients() {
        return connections.values();
    }
}
