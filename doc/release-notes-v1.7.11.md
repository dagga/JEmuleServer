## JEmuleServer 1.7.11

### Fix

- **A relay is no longer held to the flood limit of one client (#85).** A relay sends the searches and the source
  requests of all its clients from one address, and its relay server counted them as those of a single client
  (`floodMaxRequestsPerSecond`, 50 by default). The requests above the limit were dropped without an answer, and new
  connections refused: the relay then left its relay server alone for 30 seconds, and its clients got the results of its
  fallback index. The sessions of the relays of `relayClients` are now exempt. Every other client is still limited, from
  the same address too.

### Upgrade notes

- Only the relay server needs this version, with the address of its relays in `relayClients`.
- No database change, and no setting to change. The server version announced to clients stays 17.18.
