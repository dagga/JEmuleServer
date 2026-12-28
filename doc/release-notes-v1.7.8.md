## JEmuleServer 1.7.8

### Fixes

- **The file index closes cleanly when the server stops with many clients (#167).** On a server with thousands of
  clients and a large index, a clean stop could leave the index unclosed. The next start then rebuilt it from the
  database before opening the ports: 36 minutes with 36 million files. The clients leaving together now share the
  refreshes of the index, and nothing interrupts a write of the index before it is closed.
- **Progress of a rebuild.** A line in the log every million files while the index is built from the database.

### Upgrade notes

- No database change, and no setting to change. The server version announced to clients stays 17.18.
- The stop of the version being replaced still has the defect. On a server with many clients, the first start of 1.7.8
  may therefore rebuild the index one last time.
