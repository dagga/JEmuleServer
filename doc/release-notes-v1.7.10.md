## JEmuleServer 1.7.10

### Fixes

- **Right source counts for the clients of a relay (#85).** A search result now shows the higher of the relay server's
  count and of the clients of the relay sharing the file, for the sources and for the complete ones. Three clients
  sharing a file were shown as one source, and none complete. A file whose only sources are on the relay is no longer
  left out of the results.
- **A client of a relay no longer lowers a known count.** On the relay server, the count of a file published by the
  clients of a relay only raises the one known. It replaced it: a file with 50 sources on Kad could go down to 1.
- **A relay sends its files again once a day.** It never forgot what it had sent: a lower count was never learnt, and a
  file reset or purged on the relay server did not come back.
- **A client is one source.** The source count a client claims in the files it publishes is ignored.
- The complete source counts given by the other servers are shown in the search results.

### Known limits

- The searches filtered on the number of sources use the relay server's own count.
- A file shared on the relay and on its relay server shows the higher of the two counts, not the total.

### Upgrade notes

- Upgrade the relay server first, then its relays: with an older relay server, the daily posts of a relay would lower
  its counts more often.
- No database change, and no setting to change. The server version announced to clients stays 17.18.
