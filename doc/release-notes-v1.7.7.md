## JEmuleServer 1.7.7

### Fixes

- **A UDP port keeps receiving after an answer that cannot be sent (#161, #163).** Such an answer made the server
  close the UDP port and bind it again only 5 seconds later. The datagram is now dropped alone, and so is one that
  cannot be handled. Upgrading is recommended for every public server.
- **Earlier sessions of a client closed when it logs in again (#152).** A client that opened new connections without
  closing the old ones kept them all: on one server, 2,815 sessions of a single client were counted as clients. At
  login, the earlier sessions with the same user hash and IP are now closed. Relay, index update and known servers are
  not concerned.
- **IPv6 dial-backs given back over time (#153, #156).** The 4 dials of a connection were never given back, so a long
  session whose address changed a few times could not be tested again. One dial now comes back every 30 minutes, up to
  4, and an address announced meanwhile is held, then dialled.

### NAT traversal

All of it stays off by default.

- **LowID hole punch over IPv6 (#157, #159).** With the new option `publicIpv6`, two LowIDs of this server that both
  have IPv6 learn each other's IPv6 endpoint, which helps most behind a carrier NAT where the IPv4 punch fails. It is
  ed2k-server's extension: `ST_IPV6` and `ST_NATT_IPV6` in `OP_SERVERIDENT`, the proven `0x9F` over IPv6, and a
  54-byte `0x61`. See `doc/ipv6.md`, section 4.
- **Cross-server NAT callback over IPv6 (#158, #160).** The same between two LowIDs on different servers, with
  `natCallbackCrossServer` on as well. See `doc/nat-callback-cross-server.md`.
- **The requester's user hash in the cross-server wake (#154, #155).** Two LowIDs on different servers that both
  require obfuscation can now connect.
- **Only the clients that opted in are woken (#162, #164).** A cross-server request over IPv4 also woke clients with
  the hole punch alone, which had not asked for the callback.
- **New counters** in the `nat` console command and the panel's "NAT traversal" tile: wakes with a hash, proofs over
  IPv6 and 54-byte `0x61`.

The IPv6 dial-backs, the hash in the wake and both IPv6 parts were tested by got3nks with aMule and eMuleQt; thank you!

### Upgrade notes

- No database change, and no setting to change. The server version announced to clients stays 17.18.
- To turn the IPv6 hole punch on, set `publicIpv6` to the global IPv6 address the server sends from, turn on
  `natCallback`, `natCallbackToken` and `natHolePunch`, and open UDP on port + 4, + 12 and + 14 over IPv6.
