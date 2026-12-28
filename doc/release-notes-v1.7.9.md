## JEmuleServer 1.7.9

An upgrade is recommended for every server.

### Fixes

- **Tags of the published files are bounded.** In relay mode, one file with too many or too large tags could stop the
  files found by the relay from reaching its relay server, or lose the files sent with it. Such a file is now sent
  without its oversized tags, and a batch that the relay server cannot read is not posted again. The index keeps one
  tag of each name, and a file type longer than 64 characters is ignored.
- **A LowID client is no longer described to another one.** A LowID client that asked for another LowID client to call
  it back was also given the IP, port and user hash of that client, which had not agreed to it. It no longer gets
  them. The callback itself is unchanged. Two LowID clients still reach each other by the NAT traversal options, which
  both sides opt in to.
- **A clean disconnect is no longer a warning (#141).** A client that closes its connection between two packets is
  logged at DEBUG, next to the `Disconnected` line. A connection closed in the middle of a packet is still a warning.
- **No HighID test for the sessions of a relay (#142).** The logins of a relay listed in `relayClients` get a LowID at
  once: the test always failed, as nothing listens on the port a relay announces.

### Tests

- A new test checks that nothing identifying a LowID client goes from a relay to its relay server (#85).

### Upgrade notes

- No database change, and no setting to change. The server version announced to clients stays 17.18.
