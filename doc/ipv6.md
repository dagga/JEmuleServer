# IPv6 support and limitations

This document explains how JEmuleServer handles IPv6 and what to expect from it.

## 1. What works

- **Listening**: the server binds its TCP and UDP sockets to the IPv6 wildcard address (`::`) when the platform
  supports it, which accepts both IPv6 and IPv4 clients. It falls back to IPv4 (`0.0.0.0`) otherwise. Starting the
  JVM with `-Djava.net.preferIPv4Stack=true` (as `./gradlew run` does) disables IPv6.
- **Connections**: an IPv6 client can connect, log in, publish its files and search.
- **IPv6 sources** (opt-in, `ipv6Sources`): a client that is LowID on IPv4 but reachable on a public IPv6 address is
  given as an IPv6 source to the clients that can read one. See section 3.
- **IPv6 hole punch** (opt-in, `publicIpv6`): two LowID clients of this server learn each other's IPv6 UDP endpoint
  and meet over IPv6. See section 4.

## 2. Protocol limits

The classic ed2k protocol only carries 4-byte IPv4 addresses: client IDs, sources (`OP_FOUNDSOURCES`,
`OP_GLOBFOUNDSOURCES`), callbacks and the server address (`OP_SERVERIDENT`). Only the two extensions below add IPv6
addresses, and only for the clients that speak them: IPv6 source records (section 3) and the IPv6 hole punch
(section 4). As a consequence:

- An IPv6 client always gets a **LowID**: its address cannot be its ID. Like any LowID, it is returned as a source
  and other clients reach it through a callback (`OP_CALLBACKREQUESTED` asks it to connect to the requester's IPv4
  address, so it needs IPv4 connectivity as well).
- An IPv6 client **cannot request callbacks**: the callback carries the requester's address, which must be IPv4.
  It can download from HighID sources only, except through the extensions below.
- The **IP filter** only applies to IPv4 clients (including IPv4-mapped IPv6 addresses): `ipfilter.dat` describes
  IPv4 ranges only.
- The server announces an **IPv4 address** in `OP_SERVERIDENT`: the configured `publicIp` if it is IPv4, otherwise
  an auto-detected IPv4 address, or the IPv4 address the client connected to. Its IPv6 address is only in the tag
  `ST_IPV6` of the IPv6 hole punch (section 4).

## 3. IPv6 sources

aMule (master, behind its experimental `ENABLE_IPV6` build option) and eMuleQt announce their IPv6 address to the
server, and ed2k-server and eNode-go publish it as a source. JEmuleServer implements the same extension, as specified
by aMule master a6d6290be0 (`docs/IPv6_Server_Sources.md`, `src/include/protocol/ed2k/Client2Server/TCP.h`) and the
"IPv6" section of the ed2k-server README. It is off by default: set `ipv6Sources=true` in `server.properties`. It
stays off, whatever the setting, when the JVM runs with `java.net.preferIPv4Stack=true`: the server could not dial an
IPv6 address. The setting applies to new logins.

### Wire

| Direction | Element | Value | Meaning |
|---|---|---|---|
| client → server | `OP_LOGINREQUEST` tag `CT_MOD_IP_V6` | `0xAE`, `TAGTYPE_HASH`, 16 raw bytes | the client's IPv6 address; it also tells that the client reads IPv6 source records |
| server → client | `OP_IDCHANGE` TCP flags | `0x4000` | the server sends IPv6 source records |
| server → client | `OP_IDCHANGE` TCP flags | `0x8000` | the server accepts `OP_IPV6_UPDATE` (aMule trusts it only with `0x4000`) |
| server → client | `OP_IDCHANGE` TCP flags | `0x400000` | the server dials an address back before publishing it |
| client → server | `OP_IPV6_UPDATE` | `0x63` (`0xE3`), `<IPv6 16>` | a new address, or all zeros to withdraw it; no reply |
| server → client | `OP_SERVERIDENT` tag `ST_IPV6_STATUS` | `0xAB`, uint8 | `0x01` address held, `0x02` reachable, `0x04` dialled back |
| server → client | `OP_FOUNDSOURCES` record | `<0xFFFFFFFF 4><port 2><IPv6 16>` | an IPv6 source |
| server → client | `OP_FOUNDSOURCES_OBFU` record | `<0xFFFFFFFF 4><port 2><crypt options 1>[<user hash 16>]<IPv6 16>` | an IPv6 source; the address is always last, after the obfuscation fields |

The 3 flags are announced together when the option is on. This extension does not announce the server's own IPv6
address (`ST_IPV6`, the same tag number `0xAE` in `OP_SERVERIDENT`): only the IPv6 hole punch does (section 4), and
clients connect to the server over IPv4.

### Dial-back

An announced address is only the client's word, and many home routers drop inbound IPv6. So the server publishes an
address only once it has reached the client on it:

1. The address of the login tag, or of an `OP_IPV6_UPDATE`, is held. A client announcing an address that is not
   global unicast (`2000::/3`: never loopback, link-local, unique local, multicast or IPv4-mapped) reads IPv6 records
   but has no address held.
2. Once the login answers are sent (or at once for an update), the server connects to `[address]:login TCP port` on a
   thread of its own and runs the HighID test there: it sends `OP_HELLO` and expects an `OP_HELLOANSWER` carrying the
   user hash that logged in. The test uses `lowIdCheckTimeoutSeconds` (5 s when it is 0).
3. aMule reads `ST_IPV6_STATUS` from every `OP_SERVERIDENT`, so each step goes to the client in a new one: `0x01`
   while the dial runs (in the login's one, or in one sent as an update's dial starts), then `0x07` (reached: the
   address is published) or `0x05` (not reached: it is not). The server never publishes without a dial, so it never
   sends `0x03`. A withdrawn or unusable address gets an `OP_SERVERIDENT` without the tag.
4. The same address announced again keeps its verdict, except after a failure: it is dialled again, for a pinhole
   opened since (aMule sends it again once in that case). A new address is held back until its own dial.
5. At most 4 dials in a burst, the login's included, then one dial given back every 30 minutes, up to 4, as
   ed2k-server 0.9.91: the address goes where the client points it, so a client naming new addresses gets at most 48
   more dials a day. A long session whose prefix rotates or whose pinhole closes still gets its new address dialled
   (ed2k-server#67, #153). An address announced while every dial is spent is held with status `0x01` (a test still to
   come, as ed2k-server and eNode-go), not published, and dialled by a timer once a dial comes back: aMule sends the
   same address again only when its pinhole opens, so it would otherwise stay unpublished. The same address repeated
   after a dial came back is dialled at once.

aMule sends an address nothing has proved yet only in `OP_IPV6_UPDATE`, right after an `OP_IDCHANGE` with `0x4000`,
`0x8000` and `0x400000`: the login comes before the flags. Both the update and the dial-back are therefore needed, and
a non-zero `OP_IPV6_UPDATE` makes the client a reader of IPv6 records as the login tag does (ed2k-server
`apply_ipv6_update()`); an all-zero one ends it.

A client that announces the crypt layer in its login (`CT_SERVER_FLAGS`, `SRVCAP_SUPPORTCRYPT` or
`SRVCAP_REQUIRECRYPT`) is dialled with eMule's client-to-client obfuscation first, as ed2k-server and eNode-go do; the
HighID test of the login does the same. A client that requires the layer accepts a plain connection only as the test
of the server it is logging in to, recognised by the server's IPv4 address (`AwaitingTestFromIP`): never over IPv6.
aMule and eMule have no strict mode (`IsClientCryptLayerRequiredStrict()` always returns false); only eMuleQt's hidden
`cryptLayerRequiredStrict` option, off by default, refuses the plain IPv4 HighID test as well. The plain dial is only
the fallback when the obfuscated handshake fails on a client that does not require the layer; a refused or timed out
connection is not dialled again. `obfuscatedFirewallCheck=false` (hot) goes back to plain dials only.

### Who gets IPv6 records

As ed2k-server since 0.9.83:

- only a client that announced an address (login tag or update, not withdrawn) and that is **LowID**: a HighID client
  reaches a LowID source by callback, which always works for it, and an IPv6 dial could fail where the callback would
  not;
- only for a source that is **LowID** on IPv4 and whose address the dial-back reached: a HighID source is reachable
  over IPv4 already. The other sources keep their usual record, and the requester's own record stays a classic one.

IPv6 records never leave the TCP answers to the clients that read them: not `OP_GLOBFOUNDSOURCES` (UDP), not the
answers to another server (relay mode, index update), not the server gossip. There, `0xFFFFFFFF` is above
`0x00FFFFFF` and would pass as the HighID 255.255.255.255. This server never announces `CT_MOD_IP_V6` to another
server, so it is never sent IPv6 records; a source answer carrying one anyway (relay `OP_FOUNDSOURCES`,
`OP_GLOBFOUNDSOURCES`) is read up to that record, which is dropped with the rest of the answer.

## 4. IPv6 hole punch

Two LowIDs behind stateful IPv6 firewalls can meet over IPv6 only if both punch at about the same time, so each must
learn the other's IPv6 UDP endpoint from the server. It helps most behind a carrier NAT, where the IPv4 punch often
fails while native IPv6 keeps the port. This is ed2k-server's IPv6 extension of the LowID hole punch
([andrey23127/ed2k-server#69](https://github.com/andrey23127/ed2k-server/issues/69), its README, "IPv6 UDP hole
punch"), which aMule master, eMuleQt and eNode-go speak (#157). It is off by default, and independent of
`ipv6Sources`.

### Requirements

- `publicIpv6` set to the public IPv6 address of the server, a global unicast address (`2000::/3`). It is never
  detected; empty, or any other address (ignored with a warning), the extension is off.
- **`publicIpv6` must be the address the host sends from.** The UDP sockets are bound to the wildcard, so the system
  picks the source address of the answers. A client sends to `publicIpv6`, and its firewall drops an answer coming from
  another address. On a host with several IPv6 addresses (privacy addresses, several prefixes), check with
  `ip -6 route get 2001:4860:4860::8888`: the address after `src` is the one to configure.
- `natCallback`, `natCallbackToken` and `natHolePunch` on: over IPv6 only a `0x9F` proven with the session token
  counts.
- UDP ports TCP + 4, TCP + 12 and TCP + 14 (4665, 4673 and 4675 with the default port) open **over IPv6** in the
  firewall of the host and in the one of the hosting provider, if any: rules made for IPv4 often leave IPv6 closed.
- A JVM and a system with IPv6. With `-Djava.net.preferIPv4Stack=true` (as `./gradlew run` sets it) the UDP ports are
  bound over IPv4 and nothing is announced.

### Wire

| Direction | Element | Value | Meaning |
|---|---|---|---|
| server → client | `OP_SERVERIDENT` tag `ST_IPV6` | `0xAE`, `TAGTYPE_HASH`, 16 raw bytes | `publicIpv6`, where the client sends its `0x9F` |
| server → client | `OP_SERVERIDENT` tag `ST_NATT_IPV6` | `0xA7`, uint8 bit mask | `0x01`: the proof `0x9F` is taken over IPv6 and `0x61` may have 54 bytes; `0x02`: obfuscated UDP is taken over IPv6; `0x04`: so is the cross-server NAT callback |
| client → server, UDP over IPv6 | `0x9F` `OP_NATT_KEEPALIVE` | `<user hash 16><counter 4><mac 16>` | the proof form only, plain to TCP + 4, or obfuscated to TCP + 12 or TCP + 14 |
| server → client, TCP | `0x61` `OP_LOWID_HOLEPUNCH_INFO` | the 36 bytes known over IPv4, then `<peer IPv6 16><peer IPv6 UDP port 2>` at offset 36 | 54 bytes, when both sides have a fresh IPv6 endpoint |

- **Announcement.** The two tags go together, only to a client that gets the session token (`ST_NATT_TOKEN`): an
  unsolicited tag makes some mods drop the connection. Bit `0x01` needs TCP + 4 bound over IPv6, bit `0x02` also
  TCP + 12 and TCP + 14, bit `0x04` also `natCallbackCrossServer`. With bit `0x04`, both tags are in the server
  description over UDP too (`0xA3`, new format), for the clients of other servers.
- **Keepalive.** An accepted proof fills an IPv6 slot of the session (address, port, time), kept 600 s, and never
  changes the IPv4 endpoint nor the announced UDP port. The counter is shared by both families, so a proof seen over
  one cannot be played again over the other. The user hash alone is never believed over IPv6.
- **`0x61`.** With one IPv6 endpoint or none, the pair gets the same 30 or 36 bytes as before. In the 54-byte form the
  reader's own IPv4 endpoint (bytes 30 to 35) is always written, as zeros without a fresh IPv4 `0x9F`, so that offset
  36 never moves. Two clients with a fresh IPv6 endpoint need no IPv4 one: the peer's IPv4 address is then zero, and the
  `0x62` reasons 4 and 5 do not apply to them.
- **Obfuscation.** The server UDP key of an IPv6 client comes from its /64 (the first 8 bytes of its address), so it
  survives a change of temporary address. The client gets it over IPv6 like over IPv4: from the status reply (`0x97`)
  of a request to TCP + 4 or of a crypt ping to TCP + 12.

- **Clients of other servers.** With `natCallbackCrossServer`, a client logged in to another server can ask for the
  IPv6 endpoint of a LowID here (#158): see [Cross-server NAT callback](nat-callback-cross-server.md#over-ipv6).

The console `nat` command and the panel's "NAT traversal" tile count the proofs taken over IPv6 and the 54-byte
`0x61`.

## 5. Tests

Integration tests use `InetAddress.getLoopbackAddress()`, so they pass whether the loopback is `127.0.0.1` or `::1`.
The dial-back tests use `::1` and are skipped when the JVM or the host has no IPv6. So is `NattIpv6EndToEndTest`, which
runs the IPv6 hole punch and the cross-server callback over IPv6 against a real server, with TCP and UDP sockets on the
loopback addresses.
`FirewallCheckerTest` dials a test client that requires the crypt layer over `127.0.0.1` and `::1`; that client plays
the receiving side of the obfuscated handshake, written from eMule's protocol description.
