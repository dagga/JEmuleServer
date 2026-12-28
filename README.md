# JEmuleServer

JEmuleServer is an eMule server written in Java (version 1.7.11).

Downloads (installers and JAR) are on the [releases page](https://github.com/dagga/JEmuleServer/releases); the changes
of each version are described in `doc/release-notes-v<version>.md` (latest: [1.7.11](doc/release-notes-v1.7.11.md)).

## Why this project?

JEmuleServer aims to provide a modern, open-source (LGPLv3) eMule server using current Java features such as Virtual
Threads. The historical **Lugdunum/eServer** remains a point of comparison. The protocol references included in this
repository describe several of its historical extensions; the [comparison notes](doc/feature-comparison.md) separate
those documented attributions from features that cannot be verified.

Fighting the distribution of child sexual abuse material is also one of the goals of the project: a server must not
help anyone find it. JEmuleServer refuses such files, bans their hashes for good and removes them from its database,
with a filter that cannot be disabled (see [Child Abuse Filter](#child-abuse-filter)).

Since version 1.2, JEmuleServer embeds a Kademlia node: the searches of the ed2k clients also reach the Kad network,
whose content is filtered by the server before any client sees it (see [Kademlia Search Bridge](#kademlia-search-bridge)).

## Compilation

Building requires a JDK 25 (Gradle toolchain; Gradle downloads it when the machine has none). To compile the project and generate the executable JAR file (Fat JAR):

```bash
./gradlew build
```

The JAR file will be generated in `build/libs/JEmuleServer-1.7.11.jar`.

The admin web panel is a [Next.js](https://nextjs.org/) app in `admin-ui/` (TypeScript, React), exported as static
files and packaged in the JAR under `admin-ui/`. Node.js is not needed on the machine: the Gradle build downloads a
pinned Node.js LTS and npm into `.gradle/` (plugin `com.github.node-gradle.node`), runs `npm ci` from the committed
`package-lock.json`, then `next build` (task `buildAdminUi`, output `admin-ui/out`) before `processResources`. Both
steps are skipped while `admin-ui/` is unchanged. The first build needs access to nodejs.org and the npm registry.

To work on the panel, start a server, then the Next.js development server, which sends `/api/*` to that server
(rewriting `Host` and `Origin` so that its checks accept the requests):

```bash
cd admin-ui
npm ci
JEMULE_ADMIN_URL=http://127.0.0.1:8080 npm run dev   # http://localhost:3000/
```

`npm run build` writes the static export to `admin-ui/out`; `npm run typecheck` checks the types.

## Installation from the release packages

Each release on GitHub provides installers bundling their own Java runtime:
`jemuleserver_<version>_amd64.deb` (Debian/Ubuntu), `jemuleserver-<version>-1.x86_64.rpm` (Fedora/RHEL),
`JEmuleServer-<version>.exe` (Windows) and `JEmuleServer-<version>-macos-arm64.dmg` (macOS on Apple Silicon), plus the
plain JAR and a systemd unit (`packaging/jemuleserver.service`).

- The application is installed in `/opt/jemuleserver` (Linux), `Program Files\JEmuleServer` (Windows) or
  `/Applications/JEmuleServer.app` (macOS, by dragging it from the disk image).
- Started without arguments, the installed program keeps its configuration (`server.properties`, created on first
  start) and its H2 database in `~/.local/share/jemuleserver` (Linux), `%LOCALAPPDATA%\JEmuleServer` (Windows) or
  `~/Library/Application Support/JEmuleServer` (macOS).
- On macOS, the server is a console program: start it from a terminal with
  `/Applications/JEmuleServer.app/Contents/MacOS/JEmuleServer`. The package is not signed: after copying the
  application, run `xattr -dr com.apple.quarantine /Applications/JEmuleServer.app` once, or macOS refuses to open it.
  Intel Macs can run the JAR with Java 25 or later.
- Started with a configuration file argument (as the systemd unit does), relative paths are relative to the
  working directory.

The packages are built by `.github/workflows/release.yml` and published automatically when a `v*` tag is pushed.

## Running

### Run Mode (via Gradle)

You can start the server directly via Gradle:

```bash
./gradlew run
```

This task starts the JVM with `-Djava.net.preferIPv4Stack=true` (IPv4 only) and `-XX:ThreadPriorityPolicy=1`; use
the JAR for IPv6. When a `server.properties.local` file exists (git-ignored, for the local database user and password
of a development machine), it is used instead of `server.properties`.

### Manual JAR Launch

Once the project is compiled, you can start the server with the following command (Java 25 or later; on Java 21 a
client thread blocked in a `synchronized` block holds its carrier thread, which on one CPU stalls every client):

```bash
java -XX:MaxRAMPercentage=75 -XX:ThreadPriorityPolicy=1 --add-modules=jdk.httpserver -jar build/libs/JEmuleServer-1.7.11.jar [config_file] [port]
```

- `-XX:ThreadPriorityPolicy=1`: on Linux, the JVM ignores thread priorities without it. The server runs its threads
  in five tiers, highest first: admin interfaces, client connections, searches, ingestion (indexing and database
  writes), regular operations; ingestion and regular operations never hold back a client or a search. Lowering a
  priority works for any user; raising the admin tier above the clients needs root or `CAP_SYS_NICE`. The startup log
  says whether the priorities are applied. The .deb and .rpm launchers already pass the option.
- `-XX:MaxRAMPercentage=75`: lets the heap grow to 75% of the RAM instead of 25%; the .deb and .rpm launchers
  already pass it. On a 1 GB server, prefer the explicit heap options of the minimal server (see Memory sizing
  below).

JVM options used by the server:

| Option | Effect | When |
|---|---|---|
| `--add-modules=jdk.httpserver` | Loads the HTTP server module of the admin web panel and its API. | Always (the launchers pass it). |
| `-XX:ThreadPriorityPolicy=1` | Applies the thread priority tiers on Linux. | Always on Linux (the launchers pass it). |
| `-XX:MaxRAMPercentage=75` | Heap up to 75% of the RAM instead of 25%. | Dedicated server with enough RAM; the .deb and .rpm launchers pass it. |
| `-Xmx<size>` | Maximum heap, replaces `MaxRAMPercentage`. | Sized from `maxFiles` (see Memory sizing): 750m on the minimal server, 6g on the reference server. |
| `-Xmn48m` | Young generation of 48 MB instead of a third of the heap. | With `-Xmx` on a small server. |
| `-XX:MinHeapFreeRatio=10 -XX:MaxHeapFreeRatio=30` | After a full collection, the JVM gives back to the system the heap beyond 30% above what is in use, and grows it again when needed. | Small server whose RAM is short. |
| `-XX:+UseCompactObjectHeaders` | Object headers of 8 bytes instead of 12 (Java 25). | Any server: about 4% less live heap for the index. |
| `-XX:MarkSweepDeadRatio=0` | A full collection of the serial collector compacts every dead object instead of leaving up to 5% of the old generation as dead space. | One CPU (serial collector), so that the heap guard measures the live heap only. |
| `-Djdk.virtualThreadScheduler.parallelism=2` | Two carrier threads for the client virtual threads instead of one per CPU, time-sliced by the system: a long client request (large file offer, source list) no longer holds back the others. Searches run on their own threads anyway. | Optional, one CPU. |
| `-Djava.net.preferIPv4Stack=true` | Do not use: it disables the IPv6 listener. | Never. |

- Note: The server binds to the IPv6 wildcard when available, so IPv6 clients can connect. Avoid forcing the JVM to
  prefer IPv4 (i.e. do not use `-Djava.net.preferIPv4Stack=true`) if you expect IPv6 connectivity. The ed2k protocol
  only carries IPv4 addresses: IPv6 clients get a LowID and cannot request callbacks. With `ipv6Sources` (off by
  default), the IPv6 address a LowID client proves reachable is given as a source to the clients that read IPv6
  source records, as aMule and eMuleQt do; with `publicIpv6` (empty by default), two LowID clients can meet over IPv6
  (see [IPv6](doc/ipv6.md)).
- `[config_file]`: Optional, path to a custom configuration file (defaults to `server.properties` if present).
- `[port]`: Optional, overrides the port defined in the configuration.

### Memory sizing

Since 1.4 the known files are indexed with [Lucene](https://lucene.apache.org/), on disk: the directory
`<databasePath>.index` next to the H2 database (with MySQL too), read through mmap, outside the heap. The index holds
the MD4 hash, name, size, type and source count of each file, the words of its name and the media tags searches filter
on (source count, artist, album, title, length, bitrate, codec, rating). The database stays the reference: a clean
stop records the same token in the index and in the database, and the next start reopens the index at once if both
still hold it. Otherwise (a crash or a `kill -9`, a restored backup, other child abuse keywords) the start rebuilds the
index from the database, which takes about as long as loading the files did up to 1.3. After changing the database by
other means than the server, delete the directory while the server is stopped: the next start rebuilds it. A file
written to the index reaches the searches at the next refresh of the index, every `indexRefreshSeconds` (10 by default,
applied without restart). Each refresh following source count changes rewrites the source counts of every index segment
holding a changed file, which on a large index costs a large share of the CPU: a shorter period shows new files and
counts sooner for more CPU. Lookups by hash (publishing, source requests) see the writes at once.

The heap only keeps what changes all the time or is searched by substring: the online sources of the files, the
dictionary of the name words and of the media tag values, and the writes not yet visible to the searches. On the
production database of the new reference server (2,398,695 files, October 28, 2026), the index took 110 MB of heap
(about 46 bytes per file) and 371 MB of disk with 1.4.2 (about 155 bytes per file), against 561 MB of heap for the
index of 1.3.
The operating system keeps the index files it reads in its page cache: RAM left free outside the heap speeds the
searches up. New files are refused, as at `maxFiles`, when the disk of the index has less than 512 MB free.

Up to 1.3 every file was kept in the heap, in arrays of primitive values: about 270 bytes per file since 1.2.24 (350
before). The calibrations below were measured with that index; the heap they give is now more than the server needs.

Two production calibrations are kept, each with its configuration file in `config/`:

- the **reference server** (`config/server-reference.properties`), sized for 10,000,000 files on 12 GB of RAM;
- the **minimal server** (`config/server-minimal.properties`), the smallest machine the server runs on in production,
  1 GB of RAM for about 2,200,000 files.

#### Reference server for 10,000,000 files

| | |
|---|---|
| CPU | 6 vCPU, Intel Core (Haswell), KVM virtual machine |
| Memory | 11.4 GB of RAM, no swap |
| Disk | 99 GB |
| System | Rocky Linux 10.2, OpenJDK 25 |
| Launch | `java --add-modules=jdk.httpserver -Xmx6g -XX:+UseCompactObjectHeaders -XX:ThreadPriorityPolicy=1 -jar JEmuleServer-<version>.jar server-reference.properties` |
| `server.properties` | `config/server-reference.properties`: `maxFiles=10000000` |

Measured with 1.2.28 on October 26, 2026, from a copy of the minimal server's database:

| | |
|---|---|
| Startup (database load) | 2,017,799 files in about 3 minutes 30, against 10 minutes on the minimal server |
| Live old generation | 464 MB (about 230 bytes per file) |
| Heap guard | 4,915 MB (80% of the 6 GB heap) |
| Java process | about 1.9 GB resident |

Why these settings:

- With several CPUs the JVM uses the G1 collector, whose old generation can take the whole heap: the options of the
  minimal server (`-Xmn48m`, the heap free ratios, `-XX:MarkSweepDeadRatio=0`) are for the serial collector and are
  left out.
- `-Xmx6g`: 10,000,000 real files take about 2.7 GB of live heap (270 bytes per file, the most measured in
  production), plus 1/8 for the next growth of the index arrays: about 3 GB, 62% of the 4.9 GB the heap guard allows.
  The rest leaves G1 room to collect concurrently and covers the clients, Kad and the searches. With about 0.5 GB
  outside the heap and about 2.8 GB of database file in the page cache (275 bytes per file), the machine keeps
  2 GB of its RAM free, without swap.
- `maxFiles=10000000`: the target of this machine; the heap guard would only stop the index at about 16,000,000.
- `./gradlew benchmark -Pfiles=10000000 -Pheap=6g -Pcpus=6` loads 10,000,000 synthetic files in 257 s (4,019,387
  distinct words) with 767 MB of heap: generated names are much shorter than real ones (80 bytes per file), so size
  the heap from the production figures above. A search for a common word then takes about 0.7 s, a rare word 17 ms.
  Its database reaches 13 GB before the compaction (1.7 GB after): run it with `java.io.tmpdir` on a disk, not a
  small tmpfs.

#### Minimal server on 1 GB of RAM

The first production server runs with this calibration:

| | |
|---|---|
| CPU | 1 vCPU, AMD EPYC at 2.1 GHz (KVM virtual machine, model and boost hidden by the hypervisor) |
| Memory | 947 MB of RAM, 1 GB of swap (two 512 MB swap files) |
| Disk | 9.8 GB |
| System | Fedora Linux 43 Server, OpenJDK 25 |
| Launch | `java --add-modules=jdk.httpserver -Xmx750m -Xmn48m -XX:MinHeapFreeRatio=10 -XX:MaxHeapFreeRatio=30 -XX:MarkSweepDeadRatio=0 -XX:+UseCompactObjectHeaders -XX:ThreadPriorityPolicy=1 -jar JEmuleServer-<version>.jar server.properties` |
| `server.properties` | `config/server-minimal.properties`: `maxFiles=2200000` (the default is 2,000,000) |

Measured with 1.2.19, 706,165 files and 196,532 banned hashes:

| | |
|---|---|
| Live heap after a full collection | 252 MB (about 360 bytes per file) |
| Java process | about 490 MB resident |
| Database file (`jemule_db.mv.db`) | 168 MB (about 240 bytes per file) |
| Startup (database load) | about 3 minutes |

Measured with 1.2.22, 825,542 files and 232,355 banned hashes, after a full collection:

| | |
|---|---|
| Live heap | 293 MB (about 350 bytes per file) |
| Old generation kept by the JVM | 419 MB with the heap free ratios, 503 MB without them |
| Java process | 549 MB resident with the heap free ratios, 616 MB without them |
| Database file (`jemule_db.mv.db`) | 250 MB |
| Startup (database load) | about 4 minutes 30 |

Measured with 1.2.23 at 1,521,140 files (Kad and server searches then ignored `maxFiles`): 528 MB of live heap, the old
generation 95% full, with long full collections. Loaded by 1.2.24 from the database copy of 1.2.22 (828,413 files),
the index takes 224 MB of heap, 24% less than the 293 MB above.

The same server needed 422 MB of live heap for 686,506 files with 1.2.16 (about 615 bytes per file) and swapped:
1.2.17 shares and compacts the banned hashes, 1.2.18 stores the files in arrays, 1.2.19 shrinks the H2 cache.

Why these settings:

- `-Xmn48m`: on one CPU the JVM uses the serial collector, which gives a third of the heap to the young generation
  (218 MB out of 688 MB). That memory stays committed although it is almost empty after each collection; 48 MB is
  enough for the allocation rate of the server and leaves the rest to the old generation, where the index lives.
- `-Xmx750m`: 702 MB of old generation, of which the heap guard lets the live data fill 561 MB. The Java process
  needs about 150 MB besides the heap (metaspace, code, threads): with 600 MB of heap it took 757 MB, 554 MB resident
  and 203 MB in swap, while the system and the other processes need about 180 MB of the 947 MB of RAM. The cold pages
  go to the swap file, raised to 1 GB for that. With 650 MB of heap, 1.2.28 stopped on October 26, 2026 at 1,847,306
  files, most likely out of memory with the guard at 481 MB; with 700 MB it ran 1,847,313 files with 410 MB of live
  heap, 629 MB resident, 116 MB of RAM available and 251 MB of swap used.
  `./gradlew benchmark -Pfiles=1200000 -Pheap=600m -Pcpus=1` loads 1,200,000 files in 600 MB.
- `-XX:MinHeapFreeRatio=10 -XX:MaxHeapFreeRatio=30`: the serial collector keeps the old generation at the largest size
  it ever reached, i.e. after the garbage of the startup load. With these ratios, each full collection shrinks it to
  the live heap plus 30% (503 MB to 419 MB at 825,542 files) and gives about 70 MB back to the system; the heap still
  grows up to `-Xmx` as the index grows. Full collections are rare with a small young generation, so the gain shows
  after the first one.
- `-XX:MarkSweepDeadRatio=0`: by default a full collection of the serial collector leaves up to 5% of the old
  generation as dead objects (filler arrays) to avoid moving the live ones. The heap guard reads the old generation
  after a collection, so it counted that dead space as live data: in production on October 25, 2026, 16 MB of the
  405 MB it saw at 1,526,803 files were filler arrays, and up to 28 MB can be. With 0, every full collection compacts
  everything, which takes slightly longer but is rare here.
- `-XX:+UseCompactObjectHeaders` (Java 25): object headers of 8 bytes instead of 12. Loaded from the production
  database copy of October 25, 2026 (1,521,140 files) with the options above, the index takes 341 MB of live heap
  instead of 355 MB.
- `maxFiles=2200000` (the default is 2,000,000): bounds the index. Beyond it, new files are refused, whatever brings
  them (clients, Kad, other servers); files already known still get their new sources. It applies at once from the
  Settings view of the web panel, without a restart. From 410 MB of live heap at 1,847,313 files, about 250 bytes per
  new file and about 30 MB for the next growth of the index arrays by 1/8 come to about 2,300,000 files within the
  561 MB the guard allows, so `maxFiles` stops the index first, with little margin.
- **Heap guard** (always on): new files are also refused while the live data, measured after the last collection of
  the old generation, fills 80% of it (561 MB of the 702 MB here). The index then stops growing instead of running out
  of memory; the Overview's index capacity shows the fuller of the two limits and the files refused. More RAM and a
  larger `-Xmx` move the guard, not `maxFiles`.

To size another server: old generation (`-Xmx` minus `-Xmn`) of at least the files wanted × 320 bytes plus 60 MB (the
heap guard leaves 20% of it free), and RAM of at least `-Xmx` plus 300 MB. The Overview of the web panel shows the heap against its maximum and the index against
`maxFiles`. Without these options the JVM takes a quarter of the RAM; on a dedicated server
`-XX:MaxRAMPercentage=75` (passed by the .deb and .rpm launchers) is a simpler alternative, which leaves a larger
young generation.

The startup log gives the maximum heap and warns when its old generation is too small for the indexed files (about
250 bytes of live heap per file, which the heap guard lets fill 80% of it), with the number of files the guard will
let in; the Status view of the web panel shows `heapUsedMb` and `heapMaxMb`. An OutOfMemoryError makes H2
close the database: the server then reopens it at the next database operation and logs it, so that writes resume
without a restart (`databaseReopens` in the Status view), but the heap must be enlarged.

`./gradlew benchmark -Pfiles=1000000 -Pheap=768m -Pcpus=1` fills a database with the given number of files, then
reports the startup time, the heap used by the index and the search latency under these limits.

#### Disk

The database takes about 240 bytes per file. Keep free at least three times its size: a migration
or a compaction writes the file again before releasing the old one, and `deploy.sh`-style upgrades keep a copy of it.
The system logs (journald) also grow on a small disk: `journalctl --vacuum-size=50M` bounds them.

A database written by version 1.2.14 or older is migrated at the first start: the source counts move to the
`file_sources` table, the other tags are deleted, then the file is compacted. The progress is logged on the console
(about 75 seconds for 3.3 million tag rows on the minimal server); a migration interrupted halfway starts again at
the next start.

H2 does not compact the file while the startup load reads it (a compaction running during that load made the file
grow until the disk was full): the file is compacted at startup, before it is read, when less than 80% of it is used.
Once the load is over, the server checks every 10 minutes and compacts the file again when it is larger than 64 MB and
less than 50% of it is used, the same way: the database is closed for the few seconds of the rewrite, the writes wait
meanwhile, and the sizes are logged. Without it, the writes of a running server made the file grow from 200 MB to
1.4 GB in 15 hours; H2's own background compaction neither prevents that growth nor shrinks the file.

### MySQL database

Instead of the H2 file, the server can keep its database on a MySQL 8 server or a MariaDB 10.11+ one (the test suite passes on both), on the same machine
or on another one:

```properties
databaseType=mysql
databaseUrl=jdbc:mysql://127.0.0.1:3306/jemule
databaseUser=jemule
# or empty, and the JEMULE_DATABASE_PASSWORD environment variable
databasePassword=...
```

The database and its user are created once; the server creates its tables:

```sql
CREATE DATABASE jemule CHARACTER SET utf8mb4;
CREATE USER 'jemule'@'localhost' IDENTIFIED BY '...';
GRANT ALL PRIVILEGES ON jemule.* TO 'jemule'@'localhost';
```

What changes with MySQL:

- **The JVM heap only holds the index.** H2 keeps its page cache and write buffers in the heap; MySQL keeps its
  cache, the InnoDB buffer pool, in its own process. An OutOfMemoryError of the server no longer closes the database.
- **The startup load reads from the buffer pool** when MySQL kept running: restarting the eD2K server does not read
  the database from the disk again. Give `innodb_buffer_pool_size` at least the size of the database (shown in the
  Overview), RAM permitting; `innodb_buffer_pool_dump_at_shutdown` (on by default) keeps it warm across MySQL
  restarts too.
- **No compaction:** InnoDB reuses the space it frees, so the startup and online compactions of H2, and the writes
  they hold back, are gone.
- **Smaller tables since schema version 4:** the hashes take their 16 bytes instead of 32 hexadecimal characters, and
  the source count of a file is a column of `files` instead of a table of its own. A database of version 3 (1.3 to
  1.4.2) is migrated at the first start: 34 s for 2,750,631 files, its files and tags taking 483 MB instead of 723 MB.
  The random hashes split the pages of InnoDB as files arrive: `OPTIMIZE TABLE files, file_tags` with the server
  stopped gives back that room.
- **A remote server** costs a round trip per batch: the writes run on the ingestion thread, never on the clients',
  and the startup load reads 5,000 files per query. Over the Internet, add `sslMode=REQUIRED` to the URL. A lost
  connection is reopened at the next database operation, as H2 is after a fatal error (`databaseReopens`).

MySQL 8 has no query cache any more (removed in 8.0), so the searches stay answered by the index in the heap, as with
H2.

Measured on a copy of the production database (2,097,328 files, 209,479 banned names, 977 MB of H2), with MySQL 8.4
on the same machine and its default settings (128 MB buffer pool, the log synced at every commit):

| Step | H2 | MySQL |
|---|---|---|
| Import into MySQL | – | 78 s |
| Read every file | 43 s | 10 s |
| Startup load of the index | 78 s | 51 s |
| 450 searches (same index) | 7.1 s | 7.7 s |
| 10,000 new files in one batch | 0.34 s | 0.45 s |
| 9,940 source counts | 0.8 s | 4.3 s |
| One file, ban, statistic written alone | 0.02–0.1 ms | 2–4 ms |

A write alone costs a commit, which MySQL syncs to the disk; `innodb_flush_log_at_trx_commit=2` syncs once a second,
as H2 does, and halves it. The files that clients publish one by one are written together: the files queued while
the ingestion thread is busy share one transaction (10,000 at most), with H2 too.

#### H2 / MySQL non-regression

`H2MySqlEquivalenceTest` imports an H2 database into MySQL, then compares both: every file with its tags and source
count, the banned names, statistics and metrics, the results of hundreds of searches on an index loaded from each, then
the same after the same writes on both, each step timed on both sides. With `-Pmysql.url` it runs in the regular
suite on generated files (every tag type, Unicode, names differing by case or accent only, sizes beyond 4 GB). On a
real database, of which it uses a copy in `build/equivalence`:

```bash
./gradlew benchmark --tests '*H2MySqlEquivalenceTest' -Ph2=/path/to/jemule_db.mv.db -Pheap=6g \
    -Pmysql.url=jdbc:mysql://127.0.0.1:3306/jemule_test -Pmysql.user=... -Pmysql.password=...
```

The tables of the MySQL database given are dropped. On the production copy above, no difference.

#### Moving an H2 database to MySQL

1. Stop the server, and keep a copy of `jemule_db.mv.db`.
2. Create the MySQL database and its user as above, and set `databaseType=mysql` and the connection settings in
   `server.properties`, leaving `databasePath` on the H2 database.
3. Start the server. Finding the MySQL database without files and the H2 file at `databasePath`, it copies the files,
   their tags and source counts, the banned names, the metrics history and the statistics (the Kad node keeps its ID)
   before anything else, logging its progress. An import interrupted halfway resumes at the next start, after the
   last file copied.
4. The H2 file is no longer used: keep it as a backup, or delete it.

`databaseImportFromH2=false` skips the import. To go back to H2, set `databaseType=h2`: the server starts from the H2
file as it was when the import was done.

## Configuration

JEmuleServer uses `server.properties`; if it is not found, internal defaults are used. The root
[`server.properties`](server.properties) file is the complete, commented reference for all options. See the
[configuration guide](doc/configuration.md) for option groups and administration security notes.

### IP filter updates

Set `ipFilterPath` to enable the IPv4 filter and its automatic daily refresh from the HTTPS source bundled with the
server. A downloaded filter is installed only when fewer than 10% of its normalized blocked ranges differ from the
current filter. Larger changes and invalid downloads leave the current filter untouched and are recorded in the
adjacent `<ipFilterPath>.trace` file. If no filter path is configured, automatic updates are disabled.

The filter applies to the other eD2K servers (gossip, searches and source requests on other servers) and to the
sources Kad returns, not to the clients connecting to this server. The servers are checked without the ranges of
hosting providers ("hosting", "Cloud", "cloudflare:AS..." in their description, unless it also names a hostile activity
such as AP2P, phishing, fraud or fake servers): the list is made for eMule clients, and nearly every eD2K server runs
at a hosting provider. The servers listed in `serverPeers` are never blocked.

## Child Abuse Filter

The server refuses files whose name advertises child sexual abuse material, and announces it in its name
(`JEmuleServer vX (no pedo)`). It never sees the contents of a file, only the names peers give it, so the filter works
on names and search terms. Unlike `fakeFileDetectionEnabled`, it cannot be disabled.

### Matching rule

A file name, or the terms of a search, is put in lower case and every run of characters other than letters, digits and
`@` becomes one space. It matches when it contains:

- a **banned** term: a word, series, studio or site marker specific to such content (`pthc*`, `*kidporn*`...);
- or a **minor** term, or an age up to `maxMinorAge` (18 in the embedded list) written as an age (`6yo`, `12 y.o.`,
  `9 ans`, `10 jahre`), **together with** a **sexual** term.

Terms match whole words; `*` stands for any letters or digits.

### Where it applies

Every channel that brings files goes through the filter before indexing, and nothing that matches reaches a client:

- **clients** (`OP_OFFERFILES`): the file is not indexed, and the client gets one server message per offer saying how
  many of its files were refused;
- **Kad** search results (including the background pages of a Kad keyword search) and **other eD2K servers**: search
  results, [index updates](#index-update-from-ed2k-index-peers) and the [relay server](#relay-server)'s results are
  dropped before indexing and before any client sees them;
- **answers to clients**: the local search skips a matching file (even one indexed before the keywords changed), and
  every batch of results, TCP or UDP, whatever brought its files, is checked once more before it leaves.

A matching **search** (a client's `OP_SEARCHREQUEST`, or a UDP global search from another server's client) gets no
result and is sent neither to Kad nor to the other eD2K servers, nor to the relay server. The words the server offers
to its index peers (client search keywords and the most frequent words of the index) never include a matching term.

A rejected file is refused again each time it comes back, under the same name or another matching one. Up to 1.2.23
the filter also banned its hash; since 1.2.24 nothing in the server bans a hash, as a hash can be poisoned with a
matching name (see [Banned file names](#banned-file-names)).

### Database and index

The database stays clean: a start that rebuilds the [file index](#memory-sizing) deletes from the database the files
matching the current keywords. The index is rebuilt whenever the keywords changed since the last clean stop (the
index records a fingerprint of the keyword lists), after a crash, or when the index directory was deleted.

### Records and statistics

The name of every rejected file is recorded once in `banned_names`, normalized, with the reason `Child abuse material`
and the date it was first seen. These names stay in the database (the filter rejects them anyway) and are never sent to
a client. The **Blocks** view of the web panel lists the latest ones and exports all the banned names as
`banned-names.txt`. The **Overview** counts the rejected files and the refused searches.

### Keywords

The keywords are read from [`child-abuse-keywords.properties`](src/main/resources/child-abuse-keywords.properties),
embedded in the jar; the file documents its syntax. To use your own list, copy it and set its path in
`server.properties`:

```properties
childAbuseKeywordsPath=/etc/jemuleserver/child-abuse-keywords.properties
```

Your file replaces the embedded list. If it cannot be read, the server logs an error and uses the embedded list: the
filter is never left empty by a configuration error. The keywords are reloaded without a restart by `filters reload`,
by the **Filters** view of the web panel, or when `childAbuseKeywordsPath` is changed in the settings. Files already
indexed are not checked again at a reload, but they are never sent to a client, and the next start deletes them.

## Banned file names

The administrator bans file names, not hashes: a file published by a client, or found on Kad or another server, under
a banned name is refused, whatever its hash and even with `fakeFileDetectionEnabled=false`. Names are compared in
lower case, without the spaces around them. Banning a name removes the files indexed under it.

The names are kept in the `banned_names` table with their reason and date. The **Blocks** view of the web panel lists
the latest ones, bans and unbans a name, and its **Export** button downloads `banned-names.txt`, one name per line
(`GET /api/blocks/export`). The CLI has `ban`, `unban` and `blocks`.

Up to 1.2.23 the server banned hashes (`banned_hashes`), nearly all written by the child abuse filter. 1.2.24 drops
that table at its first start (database schema version 3): its hashes cannot be turned into names, the banned files
having been deleted, and the child abuse filter rejects the same names each time they come back.

## Banned eD2K servers

The administrator can ban an eD2K server by its IPv4 address, all its ports. A banned server is dropped at once from
the known and verified servers, then never probed, verified, listed (to the clients or to other servers), searched,
asked for sources or used by the index update. Its UDP server traffic (status requests, global searches,
registrations, server lists) is dropped silently, and its TCP sessions are refused like a client's: a server connects
as a client for its relay and index update sessions, and its open sessions are closed by the ban. A configured
`serverPeers` entry or the `relayServer` may be banned too: the ban wins, with a warning in the log, and relay mode is
off while the relay server is banned. Lifting a ban lets the server be discovered and verified again (a configured
peer at the next start); the relay server is used again at once.

The bans are kept in the `banned_servers` table (`ip`, `reason`, `banned_at`) of H2 or MySQL, loaded at startup. The
admin API:

- `GET /api/servers/bans`: the banned servers, the most recent first, `[{"ip": "192.0.2.10", "reason": "...",
  "bannedAt": <epoch milliseconds>}]`; `GET /api/servers` also gives a `banned` field for each known server.
- `POST /api/servers/ban` (form-encoded `ip=<IPv4>&reason=<optional, up to 240 characters>`): `{"banned": "<ip>"}`,
  400 when the address is not a dotted IPv4 address (host names are not resolved).
- `POST /api/servers/unban` (form-encoded `ip=<IPv4>`): `{"unbanned": "<ip>", "wasBanned": true|false}`.

Like the other POST requests of the panel, they need the panel's own `Origin` header. The CLI has `servers ban <ip>
[reason]`, `servers unban <ip>` and `servers bans`.

## File name cleaning

Some clients and servers alter the names of the files they relay by adding a text, such as
`[kad emule-qt.org] The Matrix Resurrections - Dual.avi`, `[torrent emule-qt.org] ...` or
`Viktor Kane - Sin testigos [kad emule-qt.org].epub`. The server gives these files their original name back.

A rule is a text, compared without case. Each group between brackets (`[...]`, `(...)` or `{...}`) holding it is
removed with its brackets, and so is the text itself where it stands outside such a group. The spaces are then tidied
up: a run of spaces becomes one, and the spaces, underscores and dashes left dangling at the start or the end of the
name before its extension go (`[kad emule-qt.org] - Song.mp3` becomes `Song.mp3`; a dash stuck to a word, as in
`-=Title=-`, stays). The extension is never changed. A name holding no rule is never touched, and a name that would be
empty or invalid once cleaned (`[kad emule-qt.org].mp3`) keeps its original name.

The rule `emule-qt.org` is written at the first start; once removed, it is not written again. The rules are kept in
lower case in the `name_cleaning_rules` table (H2 and MySQL alike) and in memory.

Where the rules apply:

- **Ingestion**: `FileIndex.addFile` and `FileIndex.addFiles` are the single way in of every channel (client publishing,
  OFFERFILES v1, Kad and server searches, index update, relay feed). They clean each file there, before it is indexed,
  saved in the database or handed to the relay server in relay mode.
- **Search results**: every result sent to a client (TCP `OP_SEARCHRESULT` and UDP `OP_GLOBSEARCHRES`) goes with its
  name cleaned, including the Kad, server and relay results that are not ingested.
- **Files already indexed**: an admin action renames them. The files table is read 20,000 files at a time in hash
  order, the database selecting those whose name holds a rule (`LOWER(name) LIKE '%rule%'`); each one is renamed in the
  Lucene index (its whole document rewritten, so that the searches find its new words; its hash, size, type, tags and
  source count stay) and in the database, one transaction per window. It runs on a thread of the ingestion tier, one
  run at a time, and stops by a flag between two windows (never by an interrupt, which would close the H2 file channel).

The admin web panel API (admin IP filter, and a same-origin `Origin` header for POST, as for the other endpoints):

| Request | Answer |
|---------|--------|
| `GET /api/namecleaning` | `{"rules":[{"text":"emule-qt.org","addedAt":<epoch ms>}],"cleanedAtIngestion":<files cleaned since the start>,"job":{...}}` |
| `POST /api/namecleaning` with `action=add&text=<rule>` or `action=remove&text=<rule>` | the `GET` object; 400 for an empty rule or one longer than 120 characters |
| `POST /api/namecleaning/apply` with `action=start` or `action=stop` | the job object |

The job object is `{"state":"idle|running|done|stopped|failed","scanned":<files read>,"renamed":<files renamed>,
"startedAt":<epoch ms>,"finishedAt":<epoch ms>,"lastError":""}`, 0 for a date not reached yet.

## File retention

A file nobody published nor found for `fileRetentionDays` days (180 by default, applied without restart; 0 keeps the
files for ever) is purged: deleted from the database with its tags and source count, and from the Lucene index, its
words leaving the dictionary when no other file has them.

- **Last seen.** The `files` table keeps the day each file was last seen (`last_seen`, in days since 1970, UTC): set
  when the file is saved, and written again the first time it is seen on a later day, whatever the channel (client
  publishing, OFFERFILES v1, Kad and server searches, index update, relay feed). The files seen today are remembered
  in a bounded set (16 bytes per file, one 64th of the heap at most, 8 MB with `-Xmx560m`), so that the files a
  client publishes at every login, or that every search finds, cost one database write a day; beyond the set, the
  database skips the rows already written today.
- **Upgrade.** The column is added at the first start of this version (H2 schema 4, MySQL schema 5) without writing
  the rows: a null `last_seen` stands for the day of the upgrade, kept in the `stats` table
  (`last_seen_migration_day`), so that nothing is purged before `fileRetentionDays` have passed. MySQL 8 and MariaDB
  10.3+ add the column instantly (`ALGORITHM=INSTANT`); older servers rebuild the table, and H2 copies it (about 6
  seconds per million files), once.
- **Purge.** Checked every hour, the first time an hour after the start, and run once a day on a thread of the
  maintenance tier: the files table is read 10,000 files at a time in hash order, and the stale files are deleted
  1,000 per transaction, with a pause of 100 ms after every query, so that the clients and the searches keep the
  database and the index. A file seen today or shared by a connected client is kept, and the database keeps a file
  seen while the purge runs. The same run resets the source counts nobody reported for `sourceCountMaxAgeDays` days
  (see [Source counts](#source-counts)), so it runs with `fileRetentionDays=0` too. Never while the database is failing (circuit breaker open), nor in relay mode, whose local
  index is no longer written; the server stop ends the batch under way. Each run logs a summary (files purged, files
  read, duration); the last complete run is shown by the console `status` command, by `/api/status`
  (`lastFilePurgeAt`, `lastFilePurgeFiles`) and in the Overview JSON under `database.filePurge`.

## Source counts

The source count a search result shows (`FT_SOURCES`) is the higher of the clients of this server sharing the file
now and of the count the other networks reported (Kad, other eD2K servers, the index update, the relay feed). A count
claimed by the client publishing the file is ignored.

- **Fresh, not a high-water mark.** The first report of a day replaces the count reported before, which may have gone
  down since; the next reports of the day, from other networks, only raise it. A file not reported again keeps its
  count for `sourceCountMaxAgeDays` days (30 by default, applied without restart): the daily [file
  purge](#file-retention) then resets it to 0, in the database and the index (`0` keeps it until the file is purged).
  The age is the file's `last_seen` day, written by every channel bringing the file, search results carrying their
  count. A file seen or reported today keeps its count.
- **Online sources.** The clients of this server sharing a file raise the count the searches sort and filter on, but
  are never saved: when they leave, the count comes back to the reported one.
- **Synthetic hashes.** Some gateways announce files that exist on no eD2K network, with made-up counts: the
  emule-qt.org bridges give their torrent (`ED2B0111`, `ED2B0112`, `ED2B0113`), usenet (`ED2B0133`) and web
  (`ED2B0153`) downloads a hash starting with `ED2B01`, which its eNode server announces with 99 sources and the
  eMule-Qt clients publish. The files whose hash starts with a prefix of `bannedHashPrefixes` (default `ED2B01`, 6 to
  32 hexadecimal digits each, comma-separated, hot) are refused by every channel and never sent in a search result;
  a client offering one is banned for a day (see [Client bans](#client-bans)). The
  files indexed before are removed with the console `files purge-prefix <hex>` or `POST /api/files/purge-prefix`
  with `prefix=<hex>` (answer `{"prefix":"ED2B01","filesRemoved":<n>}`), from the index and the database, 1,000
  files per transaction.

## Client bans

Besides the IP filter, which its daily update rewrites, two hot settings refuse clients:

- **By nickname.** `bannedClientNicks` (comma-separated, each nickname compared whole and without case; empty by
  default) refuses the logins of these nicknames: the connection is closed before anything is sent, and logged at
  INFO with the nickname and the IP. eMule-Qt clients log in as `https://emule-qt.org` and share the made-up hashes of
  the emule-qt.org bridges.
- **By behaviour.** With `banClientsPublishingBannedHashes` (on by default), a client offering a file of a
  [banned hash prefix](#source-counts) gets none of the files of that offer indexed, is disconnected and its IP is
  refused for 24 hours, at the connection and at the login; the ban is kept in memory only, a restart lifts it. Off,
  the file is only skipped, out of the client's quota.

`/api/status` counts the logins refused for their nickname (`clientNickLoginsRefused`), the clients banned for
their files (`clientPublishersBanned`), the connections refused from their IPs (`clientConnectionsRefused`), the IPs
banned now (`clientIpsBanned`) and the files of a banned hash prefix refused (`bannedHashFilesRefused`).

## HighID / LowID

At login, the server connects back to the TCP port announced by the client and sends an `OP_HELLO`. The client gets
a **HighID** (its IP address) only if it answers with an `OP_HELLOANSWER` carrying the user hash of its login
request; otherwise it gets a **LowID** and is reached through callbacks (`OP_CALLBACKREQUEST`). Checking the user
hash matters when several clients share the same public IP (NAT): the announced port may be forwarded to another
client, which must not obtain the HighID in its place.

The server therefore needs to open outgoing TCP connections to the clients.

The sessions of a relay (see [Relay server](#relay-server)) get a LowID without this test, as nothing listens on the
port they announce: those logging in under the relay's name from an address of `relayClients`. Any other client is
tested, from the same address too.

These sessions are not held to `floodMaxRequestsPerSecond` either: a relay sends the requests of all its clients from one
address. Any other client is, from the same address too.

A LowID source is of use to a HighID, which asks the server to call it back, but not to a LowID: eMule and aMule drop
LowID sources while they are LowID (`CPartFile::CanAddSource()`) and cannot have a client of the same server called
back. The answer to `OP_GETSOURCES` (`_OBFU`) of a LowID therefore holds the HighID sources, the LowID sources it gets
as IPv6 records ([doc/ipv6.md](doc/ipv6.md)), and the LowID sources it can reach by NAT traversal (below): the other
`0x1000` clients for a `0x1000` client while `natCallback` is on, and every LowID registered for the callback or the
hole punch for a client that asks with `0x60` (a UDP port in `CT_EMULE_UDPPORTS`, or `0x100000`) while
`natHolePunch` is on. The others are left out before the `maxSourcesPerFile` limit and the 255 records of the answer,
so that they no longer push out usable sources. A HighID and another server still get every source. The UDP answer
to the clients of other servers (`OP_GLOBGETSOURCES`) holds the HighID sources, and the `0x1000` LowIDs only while
`natCallbackCrossServer` is on.

Two LowID clients cannot call each other back. With `natCallback=true` (off by default), the server runs Lugdunum
eserver's NAT callback between two LowID clients of this server (aMule master, `docs/NAT_T_Protocol.md`, "Lugdunum
NAT callback"): a client that sets `0x1000` in `CT_SERVER_FLAGS` at login gets an odd LowID and a 24-byte
`OP_IDCHANGE`, other clients get even LowIDs. Such a client may send the server its UDP endpoint (`0x9F`, believed
only from its login IP) and ask, with a server-key obfuscated UDP `0xA6`, to be called back by another such client:
the target gets the requester's UDP endpoint by TCP `0x37`, or by UDP `0xA7` when it sent its own `0xA6` less than
20 s before, and punches it. A requester gets 10 requests at once then one a second, a target 20 notices then one a
second. The server sends nothing else, and no file data.

With `natCallbackToken=true` as well (off by default), a client whose UDP leaves from another public IP than its TCP
(carrier NAT, VPN) can still give its UDP endpoint (ed2k-server 0.9.88; aMule master, "Split TCP and UDP exit"). A
client that may send `0x9F` (`0x1000` or `0x100000` in `CT_SERVER_FLAGS`, or a UDP port in `CT_EMULE_UDPPORTS`) gets
16 random bytes in `OP_SERVERIDENT` (`0xAC`, with `0xA9` = 1), over TCP only and new at every login. Its 36-byte
`0x9F` `<user hash 16><counter 4><mac 16>`, the mac being the first 16 bytes of HMAC-SHA256 keyed with the token over
the hash and counter, is then believed from any address when the counter rises; a bad mac or a replayed counter moves
nothing. The token itself is never taken over UDP.

With `natHolePunch=true` as well (off by default), the server also runs ed2k-server's LowID hole punch (aMule master,
`docs/NAT_T_Protocol.md`, "ed2k-server LowID hole punch"; ed2k-server README, "Implementing a compatible client") and
sets the TCP flags `0x20000` and `0x100000` in `OP_IDCHANGE`. A LowID that sends its UDP ports at login
(`CT_EMULE_UDPPORTS`, `0xF9`) may send `0x9F` and be a target. A LowID asks with TCP `0x60` `<target ID 4><UDP port 2>`;
both sides get TCP `0x61` `<peer IP 4><TCP port 2><UDP port 2><user hash 16><role 1><peer ID 4><peer crypt 1>`, with
`<own IP 4><own UDP port 2>` appended when the reader sent a `0x9F` in the last 10 minutes, and punch towards each
other. The UDP endpoint given is that of the last `0x9F`, else the login IP with the announced port. The `0x61` is sent
again 1.2 s and 3 s later. Otherwise the requester gets TCP `0x62` `<target ID 4><reason 1>`: 1 target not logged in, 2
target HighID, 3 bad request (itself, a HighID requester, no UDP port for the requester), 4 target without a UDP port,
5 no IPv4 endpoint. Between two clients that set `0x100000` with `0x1000` in `CT_SERVER_FLAGS` (the hole-punch
extension), the target is first woken with `0x37`, and the `0x61` waits up to 3 s for its fresh `0x9F`. A target that
implements only Lugdunum's callback (`0x1000` without `0x100000`, e.g. NeoMule, NeoLoader) ignores `0x61`: when it has
sent no `0x9F` in its session, it also gets a `0x37` with the requester's endpoint, so that it dials the requester, as
ed2k-server's bridge does; not when one side requires the crypt layer and the two cannot use it. Requests share the
callback's limits.

With `publicIpv6` set as well (empty by default, needs the three options above), the hole punch also runs over IPv6
(ed2k-server's extension, spoken by aMule master and eMuleQt). The server announces that address in `OP_SERVERIDENT`
(`0xAE`, with the feature bits in `0xA7`) to the clients that get the token. A client then sends its proven `0x9F` over
IPv6 too, and when both sides did in the last 10 minutes, the `0x61` grows to 54 bytes with the peer's IPv6 address and
UDP port. `publicIpv6` must be the address the host sends from, and UDP on port + 4, port + 12 and port + 14 must be
open over IPv6. See [doc/ipv6.md](doc/ipv6.md#4-ipv6-hole-punch).

With `natCallbackCrossServer=true` as well (off by default), a client logged in to another server may ask this
server to wake one of these LowIDs (`0xA6` with requester ID 0, ed2k-server's cross-server NAT callback), announced
with `0x100000` in the UDP flags. The requester gets the target's UDP endpoint only when the target announced the
hole-punch extension; requests are limited per source IP and per target. When the hole punch also runs over IPv6
(`publicIpv6`), such a client may ask over IPv6 too, for a LowID that sent a proven `0x9F` over IPv6: both get the
other's IPv6 endpoint. See [doc/nat-callback-cross-server.md](doc/nat-callback-cross-server.md).

## Kademlia Search Bridge

The Kad network holds far more files than a single server, but nothing moderates it. JEmuleServer embeds a Kad node
that brings this content to its clients without exposing them to illicit files:

- **Bootstrap from a nodes.dat list and the clients**: at startup the node downloads a contact list from the
  `kadNodesUrls` sources (refreshed daily, cached next to the database) and sends bootstrap requests to its nodes.
  When a HighID client logs in, the node also asks its Kad ports (`listenPort + 10` and `4672`) for contacts.
  `kad bootstrap <ip> <port>` adds a node by hand.
- **Forked search**: each `OP_SEARCHREQUEST` is answered from the local index and sent at the same time to the 8 Kad
  nodes closest to its longest required word (`KADEMLIA2_SEARCH_KEY_REQ`, keyword hashed with MD4), with the whole
  query so that the nodes only return matching files. A node that returns a full page of 300 files is asked for the
  next ones, up to 900 while the client waits; a node still full then is read on in the background, one page every 25
  seconds (under the 3 requests a minute a node accepts), while its pages come back full, until the search has kept
  60,000 results from all its nodes (files with at least `kadMinSourcesForIngest` sources that pass the filters).
  These files only go to the index; the Searches view counts these background pages.
- **Word searches for the index**: Kad indexes files by word, so the other words of a search, of at least
  `kadWordSearchMinBytes` UTF-8 bytes (3 by default, Kad's own rule; 5 at most, longest first, never the words of excluded terms nor a word the child abuse filter matches),
  are then searched alone in their own keyword index, in the background. The client neither waits for them nor gets
  their files: their clean files only go to the index, even those not matching the search. These searches wait in a
  queue of 100 words (further words are dropped), 2 at a time and 20 a minute at most, and are counted in the admin
  overview (`kadWordSearches`) and `kad stats`.
- **Flood limits**: the server never sends a Kad node more requests than the node accepts per minute from one IP, so
  that the nodes neither drop its requests nor ban it.
- **Filtering**: every file returned by Kad goes through the [child abuse filter](#child-abuse-filter), the banned
  file names and the fake file detector. An illicit file is never sent to a client nor stored.
- **Cache warming**: clean Kad files with at least one source are stored in the H2 database and indexed. The next
  searches on the same terms find them locally, in the first batch of results.
- **Global searches**: the UDP global searches that clients of other servers send to this server are answered from the
  local index and, with `kadForkGlobalSearches=true`, also searched on Kad in the background to populate the
  database: once per query per 30 minutes, at most 20 per minute (3 per source IP), never for queries matching the
  child abuse filter, and never forwarded to other eD2K servers, which could send them back.
- **Kad and server sources** (`kadSourceSearchEnabled`, opt-in): when a client asks for the sources of a file
  (`OP_GETSOURCES`) and the server knows fewer than `kadSourceSearchMinLocal` (10), it answers at once with them, then
  searches Kad for the file (`KADEMLIA2_SEARCH_SOURCE_REQ` to the nodes closest to its hash) and asks the verified eD2K
  servers (`OP_GLOBGETSOURCES2`, as eMule clients do), and sends the new sources in a second `OP_FOUNDSOURCES`, which
  eMule and aMule accept at any time for a file they download. A Kad source that accepts connections is sent with its
  IP as HighID; a firewalled one is useless to an eD2K client unless it is also connected to this server: it is then
  sent with its ID here, LowID included, and reached through this server's callback. Of the other servers' sources,
  only the HighIDs are kept. The files asked within 3 seconds go in one datagram per server (35 at most). The sources
  found for a file are reused for 20 minutes (1,000 files, 80 sources each at most); a client starts at most one
  search per file every 15 minutes and 20 an hour.
- **Adaptive quota**: all clients together start at most `kadSourceSearchesPerMinute` (60) searches a minute. When
  the flood limits keep a source request from a Kad node, the quota is halved (once a minute at most, never below 5);
  after 10 minutes without such a refusal it climbs back by a tenth of the maximum.

The client waits for Kad only when nothing matches locally (cold search), at most `kadSearchTimeoutSeconds`; the files
found are then paginated by 300 with the "More" button (`OP_QUERY_MORE_RESULT`), up to the 1,800 files an eMule
client accepts. When local results exist, they are sent at once and the Kad files follow with the "More" button. A
server that cannot reach Kad answers as fast as without it.

Searches are also forked to the verified eD2K servers (UDP global search). A server answers it with its first 10 to
30 matches only, and UDP has no "More" request: when a server returns a full answer, the search is repeated on it once
per file type (at most 4 times per minute and per server), which returns about five times as many files.

**Remote search cache.** A search already played on Kad or on the other eD2K servers within the last
`remoteSearchCacheMinutes` (15 by default, applied without restart; 0 disables the cache) is not played again: the
client gets the clean results found then at once, and they are not ingested again. The same search arriving while it
is still running waits for it instead of starting another one. Searches are compared in a normalized form, so that
two clients encoding the same search differently share the results: words in lower case and split as the index splits
them (`Linux ISO` is the same as `iso` AND `linux`), the operands of AND and OR in any order. Each network keeps at most
2,000 searches, 1,000 files per search and 30,000 files in all, the oldest forgotten first; an empty answer is not
kept. The Overview's `searches` figures count the hits, misses (searches played) and joins (`kadCacheHits`,
`serverCacheHits`...).

### Index update from eD2K index peers

With `serverIndexUpdateEnabled=true` (off by default), the server logs in to each eD2K index peer (a verified eD2K
server) as an eMule client (TCP, LowID) and searches there, to index the files these peers know. A TCP search returns up to 300 files,
where a UDP global search returns about 10.

- **What is searched**: the words indexed under the most files, and the keywords of the clients' searches, without
  their filters (type, size). A word is searched again on the same server after 7 days at the earliest. Words
  matching the child abuse filter are never sent.
- **Refinements**: a search answered with a full page is searched again per file type (Video, Audio, Program, Image,
  Document, Archive, CD image), and a full type per size (1–900 MB, 900–2000 MB, above 2000 MB). A word and its
  refinements form a batch of 6 searches at most; the rest waits a day.
- **Pace**: each server has its own session and schedule, and the servers are searched in parallel. One search at a
  time per server, 8 to 40 seconds apart within a batch, minutes between batches and hours between active periods,
  at most `serverIndexUpdateMaxPerHour` (40) an hour and `serverIndexUpdateMaxPerDay` (300) a day per server. Slow
  answers or a nearly full server double the delays; a server that cuts the session, stops answering or sends a
  warning is not searched for 6 hours (24 hours the next time).
- **Indexing**: the files go through the child abuse filter, the banned names and the fake file detector; those with
  at least `serverIndexUpdateMinSources` (3) sources are indexed (ingestion channel `server index update`). Nothing is
  sent while the index is full.
- Kad is never searched this way.

The node listens on UDP port `kadPort` (default: TCP port + 11, i.e. `4672`). Its settings, with their defaults:

```properties
kadEnabled=true
# kadPort=4672
kadBootstrapFromClients=true
kadMaxRoutingContacts=500
kadForkSearchEnabled=true
kadSearchTimeoutSeconds=4
kadAutoIngestToH2=true
kadMinSourcesForIngest=2
kadNodesUrls=https://upd.emule-security.org/nodes.dat,http://www.alldivx.de/nodes/nodes.dat
kadForkGlobalSearches=true
kadWordSearchMinBytes=3
kadSourceSearchEnabled=false
kadSourceSearchMinLocal=10
kadSourceSearchesPerMinute=60
```

The bridge stays compatible with the historical eMule clients: the ed2k client-server protocol is unchanged and the
Kad files reach them as ordinary search results (`OP_SEARCHRESULT`), so clients without Kad support benefit from it
too; the Kad sources reach them as ordinary server sources (`OP_FOUNDSOURCES`). The server never publishes its files on
Kad, answers no request from other Kad nodes and never relays file data.
The packet formats, flows and tests are described in [Kademlia](doc/kademlia.md); interoperability with the eMule
and aMule Kad nodes has not been validated yet.

## Relay server

A server can run in **relay mode**: it keeps its own Kad node, its own peer servers and its own clients, but uses the
index of another server, the relay server, and feeds it with every file it finds.

On the relay (the server in relay mode):

```properties
# Relay mode: eD2K server (host:TCP-port) whose index is used and fed (default: empty, no relay mode)
relayServer=main.example.net:4661
# Admin panel HTTP port of the relay server, where the files found are posted (default: 8080, 0: no feed)
relayFeedPort=8080
# Shared secret, at least 16 characters, also set on the relay server (or JEMULE_RELAY_TOKEN); never shown
relayToken=<a long random string>
```

On the relay server (the one whose index is used):

```properties
# Relay servers allowed to post their files to /api/relay/files (host names, IPs or CIDR blocks; default: empty, nobody)
relayClients=relay.example.net
relayToken=<the same string>
```

With a relay server set:

- **The clients stay connected here.** At login, each client also gets the relay server in an `OP_SERVERLIST`
  (added to its list when it accepts server lists from servers), without any "server full" message.
- **Their searches are answered by the relay server's index**, played there through client sessions of this server
  (TCP, LowID, 4 at the same time), with the pages the "More" button brings: up to 900 results per search. The client
  is shown the higher of the relay server's source count and of the clients of this server sharing the file, and the
  same for the complete sources. The filters on these counts are the relay server's, on its own count. The client
  waits for the results at most 8 seconds; later ones come with "More". Kad and the other servers are searched meanwhile, and
  their results follow. The files go through the child abuse filter, the banned names and the fake file detector.
- **Their source requests**: the sources among this server's own clients first, then Kad's when they are few, then the
  relay server's HighID sources in a second `OP_FOUNDSOURCES` (its LowID sources are only reachable through its own
  callbacks).
- **The UDP global searches of other servers' clients** are answered with the relay server's first page (100 files at
  most), except those sent by a server, which get the local answer.
- **Every file found here goes to the relay server**: the Kad results, the other servers' results, the index update
  and the clients' `OP_OFFERFILES` (the files, not their sources). They are posted by batches of 2,000 files every
  2 seconds at most to `http://<relay server>:<relayFeedPort>/api/relay/files`, gzip compressed, with
  `Authorization: Bearer <relayToken>`. A file is sent again once a day (UTC), or when its source count rose. Each file
  carries its real source count, 0 included, and the channel that found it. The count of a file published by the
  relay's clients only raises the one the relay server knows. The relay server indexes them like search results,
  after the child abuse filter and the fake file detector, and applies its own threshold for that channel: its
  `kadMinSourcesForIngest` to the Kad files, its `serverIndexUpdateMinSources` to the index update files, one source to
  the other servers' search results, none to the files the relay's clients published. The relay's own thresholds stay
  a first filter, which saves traffic. A relay server older than 1.7.2 drops the files without a source and indexes the
  others as before; a relay older than 1.7.2 sends no channel, and its files are kept as before.
- **The local index is only a fallback.** It is no longer written (nor `maxFiles` reached: the relay server decides)
  and only answers the searches while the relay server cannot. It keeps the online sources of this server's clients.
- **The file count announced** to the clients (`OP_SERVERSTATUS`) and to the other servers (`OP_GLOBSERVSTATRES`)
  is the relay server's, as its last status gave it: the index the searches use.
- **The relay server is not searched as a peer** (UDP global searches, source searches, index update): it is asked
  over its TCP sessions already.
- A relay server that cannot be reached, or warns, is left alone for 30 seconds: the local index answers meanwhile.
  The files found wait in memory (200,000 at most, then the oldest are lost) and leave when it is back.

`/api/relay/files` is open to the addresses of `relayClients` with the token only; the rest of the admin panel keeps
`adminAllowedIps`. The posts travel in clear HTTP: open the admin port of the relay server to the relay's address only
(for example `firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="<relay IP>" port
port="8080" protocol="tcp" accept'`). `relayServer`, `relayFeedPort` and `relayClients` apply at once from the
Settings view; `relayToken` is only read from `server.properties`. The relay never shows its own fallback index: the
relay server answers `/api/relay/index` (same `relayClients` and `relayToken`) with its file count, `maxFiles` and file
history, read every 5 minutes. On the relay, the Overview, its changes and the file curve are the relay server's, the
index capacity gives way to the files sent, waiting or lost, and the Ingestion view counts the files sent by channel;
on the relay server, the Overview shows the new files the relays brought.

## Administration Interface

JEmuleServer includes a built-in web panel and a command-line interface (CLI). The web panel is enabled by default at
`http://127.0.0.1:8080/` and is bound to loopback only. It is a static app served from the JAR (no external resource:
it works on a LAN without Internet access) that reads the JSON API of the same port (`/api/*`). It fits any screen
from a phone to a wide monitor: the views are in a side bar (a bar of tabs on narrow screens), tables scroll inside
their box with a fixed header, long names and hashes are cut with an ellipsis and shown in full on hover, and the
columns can be sorted.

It opens on an **Overview**: the number of indexed files with its change over 24 hours and 7 days, the index capacity
against `maxFiles` and the heap guard, and tiles for the connected clients (with their LowID share), the heap, the verified eD2K servers,
the searches sent to Kad and to the servers, the files they found, the new files published by [OFFERFILES
v1](doc/offerfiles-v1.md) clients next to those of legacy clients, the Kad and server sources sent to the clients with
the adaptive quota, the banned file names, the database (size, and whether it had to be reopened after a fatal error) and the uptime; a meter or a status
(icon and label) flags what nears its limit. Two curves follow, over 24 hours, 7 days or 30 days: the indexed files
and the connected clients, sampled every 5 minutes and kept for a month in the `metrics_history` table, so that they
survive a restart. Hovering a curve, or the arrow keys once it has the focus, reads the samples; each curve can also
be shown as a table of daily values. The figures refresh every 30 seconds, the curves every 5 minutes. The page
follows the light or dark theme of the system.

The other views show server status, searchable clients, verified named
server peers, a monitoring view of every known eD2K server and its state, active filters, potential bot-name matches,
the banned file names, an ingestion breakdown of new database files by channel, Kad and eD2K server search counters
(queries sent and results returned), and runtime settings. On a server that has them, the Servers view also bans a
server (with a reason) and lists the banned servers to unban them, and a **Name cleaning** view manages the texts
removed from file names, with the files cleaned at ingestion and a job that applies the rules to the files already
indexed (progress, stop); the Remote searches tile then also shows the cache hits of the Kad and server searches. The bot list is
only a nickname heuristic; it does not verify or automatically block clients. From the panel you can disconnect a
client, ban or unban a file name, export the banned names, reload the IP filter, and edit any `server.properties` parameter. Settings whose scope is
`hot` (limits, timeouts, flood protection, fake-file detection) take effect immediately; `admin` settings rebuild the
admin interfaces; `restart` settings are written to the file and shown as pending until the next restart, the running server keeps
its current value. Saving updates the
file in place (comments and key order are preserved) and **Reload from file** applies external edits without a restart.
Nothing is applied when a value is invalid.

The panel's pages carry a Content Security Policy that only allows the scripts of the panel (its inline scripts by
their SHA-256 hash) and forbids framing; its changes are same-origin form posts whose `Origin` header the server checks.

The web panel has no password: any local user who can reach loopback can administer the server. Do not expose it through
a reverse proxy, tunnel, or port forward. Set `adminWebPort=0` in `server.properties` to disable it, or change the port
with `adminWebPort=<port>`.

When running interactively, CLI commands can be typed into the server terminal. For a service installation without a
terminal, set `adminPort` in `server.properties` to expose the same CLI on a TCP port bound to `127.0.0.1`, then connect
from the server machine:

```bash
nc 127.0.0.1 4670
```

The admin port has no authentication: anyone with a shell on the machine can use it. It is disabled by default
(`adminPort=0`). In such a session, `exit` and `quit` close the session; `stop` still shuts the server down.

Available commands:
- `status`: Displays server performance, uptime, core statistics and the last purge of the files not seen for
  `fileRetentionDays` (see [File retention](#file-retention)).
- `clients [text]`: Lists connected clients or searches by nickname, IP, or client ID.
- `files`: Shows file indexing statistics, fake file detection status and the banned hash prefixes.
- `files purge-prefix <hex>`: Removes the files whose hash starts with `<hex>` (6 to 32 hexadecimal digits) from the
  index and the database (see [Source counts](#source-counts)).
- `events`: Shows the number of events of each type (connections, logins, publications, searches...) since startup
  and during the last minute.
- `ban <file name>`: Bans a file name for good, whatever its case and hash (see [Banned file names](#banned-file-names));
  the files indexed under it are removed.
- `unban <file name>`: Removes a banned file name.
- `kick <client ID | nickname | ip>`: Disconnects one client, or every client using that IP, without stopping the server.
- `peers`: Lists verified server peers and their names.
- `servers`: Monitors every known eD2K server (configured, server.met, client-reported or gossip-discovered) with its
  state (candidate, probing, verified, rejected), source, reported users/files/limits, probe latency and missed probes.
- `servers ban <ip> [reason]`, `servers unban <ip>`, `servers bans`: Bans an eD2K server (all its ports), lifts its
  ban, lists the banned servers (see [Banned eD2K servers](#banned-ed2k-servers)).
- `ingestion`: Shows the number and share of new database files by ingestion channel (client push, Kad search,
  eD2K server search) since the server started.
- `searches`: Shows, for Kad and eD2K servers, the search queries forked, requests sent, results returned, files
  ingested and active searches since startup, and the UDP global searches received, searched on Kad, skipped and
  refused.
- `filters`: Shows active IP and fake-file filters.
- `filters reload`: Reloads the IP filter from the configured `ipFilterPath` and the child abuse keywords.
- `bots`: Lists potential bot matches based on nicknames only.
- `blocks`: Lists the number of banned file names and the 10 most recent.
- `settings`: Shows runtime settings.
- `settings <key> <value>`: Changes a configuration parameter while the server keeps running. Hot values take effect
  immediately, admin values rebuild the admin interfaces, and restart values are written to the file and listed as
  "after restart" until the server is restarted. For example: `settings maxUsers 200000`.
- `settings reload`: Reloads `server.properties` from disk and applies its changes without restarting.
- `settings fakeFileDetectionEnabled <on|off>`: Toggles fake-file detection (persisted to the configuration file).
- `kad status`: Shows the status of the embedded Kademlia node (`DISCONNECTED`, `BOOTSTRAPPING`, `CONNECTED`), its
  node ID, UDP port and number of contacts (`kad` alone does the same).
- `kad contacts`: Lists the 20 most recently seen Kademlia contacts (ID, address, version, liveness).
- `kad bootstrap <ip> <port>`: Sends a bootstrap request to a given Kademlia node.
- `kad stats`: Shows the Kademlia counters (searches forked, results received, files ingested, illicit files blocked,
  bootstrap and maintenance activity).
- `nat`: Shows the NAT traversal counters since the start: the options on, the LowID sessions, the `0x9F` keepalives
  accepted and ignored and their proofs (accepted, from another IP, bad, replayed), the `0xA6` callback requests, the
  `0x60` hole punch (`0x61` pairs, `0x62` failures, `0x37` bridges) and the cross-server callback, by outcome. The
  dashboard's "NAT traversal" tile shows the same figures.
- `help`: Shows the list of available commands.
- `stop`: Shuts down the server. `exit` and `quit` close a remote admin session; in the server terminal they also stop
  the server.

## Firewall Configuration (Fedora)

To allow clients to connect to your server, you must ensure your firewall is running and open the ports: **TCP 4661**
and **UDP 4661, 4665, 4672, 4673 and 4675** (with the default port 4661: UDP on port + 4, Kademlia on port + 11,
obfuscated UDP on port + 12, obfuscated server-to-server UDP on port + 14, where Lugdunum servers send theirs). On Fedora, use the following commands:

### 1. Start and enable firewalld
```bash
sudo systemctl start firewalld
sudo systemctl enable firewalld
```

### 2. Open ports
```bash
sudo firewall-cmd --add-port=4661/tcp --permanent
sudo firewall-cmd --add-port=4661/udp --permanent
sudo firewall-cmd --add-port=4665/udp --permanent
sudo firewall-cmd --add-port=4672/udp --permanent
sudo firewall-cmd --add-port=4673/udp --permanent
sudo firewall-cmd --add-port=4675/udp --permanent
sudo firewall-cmd --reload
```

### 3. Verify configuration
```bash
sudo firewall-cmd --list-ports
```

*Note: Don't forget to also configure Port Forwarding on your router/internet box if necessary.*

These commands open the ports over IPv4 and IPv6. The hole punch over IPv6 (`publicIpv6`) needs UDP 4665, 4673 and 4675
reachable over IPv6: check the hosting provider's own firewall too, whose rules may cover IPv4 only.

## Features Comparison

The [comparison notes](doc/feature-comparison.md) summarize Lugdunum features attributed by the protocol references in
this repository, alongside the modern JEmuleServer features. They distinguish historically documented protocol
extensions from release-specific capabilities that cannot be verified.

## License

This project is distributed under the **GNU Lesser General Public License v3.0 (LGPLv3)**. See the `LICENSE.LGPL` and
`LICENSE.GPL` files for more details.

## Author

**Nicolas Hernandez** (hernicatgmail.com)

## Documentation

More information can be found in the `doc/` directory:
- [Configuration guide](doc/configuration.md)
- [JEmuleServer and Lugdunum feature comparison](doc/feature-comparison.md)
- [Release notes 1.2.6](doc/release-notes-v1.2.6.md) / [1.2.5](doc/release-notes-v1.2.5.md) / [1.2.3](doc/release-notes-v1.2.3.md) / [1.2.2](doc/release-notes-v1.2.2.md) / [1.2.1](doc/release-notes-v1.2.1.md) / [1.2](doc/release-notes-v1.2.md) / [1.1](doc/release-notes-v1.1.md) / [1.0.1](doc/release-notes-v1.0.1.md) / [1.0](doc/release-notes-v1.0.md)
- [Protocols Description](doc/protocols.md)
- [Kademlia Search Bridge](doc/kademlia.md)
- [OFFERFILES v1: negotiated fast publishing](doc/offerfiles-v1.md)
- [Technical References](doc/references.md)
- [Class Diagram](doc/class_diagram.puml)
- [Connection Sequence Diagram](doc/sequence_diagram.puml)
- [Kademlia Forked Search Sequence Diagram](doc/kad_search_sequence.puml)
- [Credits](doc/credits.md)