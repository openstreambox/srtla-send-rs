<!-- Moved verbatim from AGENTS.md on 2026-10-05 by lean-rules-docs-landing-latam -->

## PARITY CONTRACT (CeraUI depends on every bullet; change only with a versioned decision)

- **Binary name** is exactly `srtla_send`, installed at `/usr/bin/srtla_send`.
- **CLI positional order:** `srtla_send <SRT_LISTEN_PORT> <SRTLA_HOST> <SRTLA_PORT>
  <BIND_IPS_FILE> [OPTIONS]`. CeraUI's `buildSrtlaSendArgs` emits them in that order.
- **`--receiver-ipv6 <IPV6>` (ADR-005) pins a receiver pair for the process.**
  `SRTLA_HOST` must then be an IPv4 literal; the flag takes one native IPv6 literal (no
  brackets, zone, port or IPv4-mapped form) on the shared nonzero `SRTLA_PORT`. Any
  other value, or port 0, exits `1` before any bind, control socket or stats file. A
  start whose listed uplinks all fail to open exits with status `69` (`EX_UNAVAILABLE`,
  confirmed 2026-12-16 in ADR-005); an empty list still waits for
  `SIGHUP`. Each uplink dials its own family's literal; startup,
  reload, reconnect, re-home and `--dry-run` never look the receiver up, and `SIGHUP`
  never changes the pair. Once running, recovery is unchanged: an all-down bond logs
  and keeps retrying the same pair. Without the flag nothing changes.
  `tests/receiver_pair_cli.rs`, `tests/receiver_pair.rs`.
- **`--verbose`** turns on debug-level logging. **`--dry-run`** parses the IP list,
  resolves the receiver, prints both, and exits `0` without binding a socket; a
  missing, unreadable, empty, or all-invalid IP list (or, with `--bind-map`, an unusable
  sidecar) exits non-zero with a specific error. `tests/cli_surface.rs`.
- **Control dialect is upstream's JSON-RPC 2.0, extended additively (ADR-004).**
  `--control-socket <path>` speaks upstream's snake_case methods (`get_status`,
  `get_stats`, `set_mode`, `set_quality`, `set_stall_deselect`, `set_conn_timeout`,
  `subscribe`, `unsubscribe`, ...). CERALIVE adds `get_capabilities` and optional fields
  inside upstream's existing payloads (`get_stats` and the `stats` topic return
  upstream's `StatsSnapshot`, whose rate field is `bitrate_bytes_per_sec`, plus
  `bytes_sent_total`, `iface`, `link_id`, `bind_map_status`, `disposition`; the ADR-001
  document with `bitrate_bps` is the FILE shape only). There is **no `hello`, no `subscribe-events`, and
  no kebab-case method**; ADR-001's transport section is superseded. Upstream's
  `SubscriptionHub` (`src/subscriptions.rs`) keeps no last frame, so a subscriber that
  needs immediate state calls `get_stats` once after subscribing. `src/control.rs`,
  `docs/CONTROL_PROTOCOL.md`, `docs/adr/ADR-004-control-dialect.md`.
- **`--capabilities-json` is the pre-spawn probe.** One line of JSON on stdout, exit
  `0`, before logging is initialized, no socket bound, no file written. Frozen key set:
  `bind_map`, `bind_map_schema_version` (1), `receiver_endpoint_pair` (true),
  `receiver_endpoint_pair_version` (1), `stats_file`, `dry_run`, `control_socket_jsonrpc`,
  `conn_timeout_ms`, `modes`. Pass `--receiver-ipv6` only when the probe reports pair
  version 1 (ADR-005). The runtime `get_capabilities` returns the **same document plus `methods`**,
  pinned by `get_capabilities_matches_the_pre_spawn_probe_document`. The load-bearing
  half is the caller's: any non-zero exit, unparseable output, or timeout means NO
  SUPPORT, so fall back to the legacy spawn. Never match on the code or the message.
  `src/capabilities.rs`, `tests/capabilities_probe.rs`.
- **Telemetry contract (`--stats-file <path>`, `--stats-file-interval <ms>`, ADR-001 +
  ADR-002 + ADR-003).** Opt-in: absent means no file is ever written. A newline-free
  JSON document, atomically published (temp sibling, `fsync`, `rename(2)`, with the
  fsync off the forwarding loop), shape
  `{"schema_version":1,"last_updated_ms":<wall-clock ms>,"connections":[{"conn_id","rtt_ms","nak_count","weight_percent","window","in_flight","bitrate_bps", ...}],"bytes_sent_total":<bytes>}`.
  `bitrate_bps` is wire bytes/s **× 8** (mandatory). `conn_id` is the string IP-list index
  (transient across a SIGHUP reorder). `window` and `in_flight` are required. Cadence
  defaults to 1000 ms. The live file and its `.tmp` sibling are unlinked on clean
  shutdown. `last_updated_ms` comes from `wall_clock_ms()`, not the monotonic
  `now_ms()`, because the consumer compares it against `Date.now()`. The document model
  is `src/telemetry_doc.rs`; publish mechanics are `src/telemetry_file.rs`; the snapshot
  is fed from upstream's `src/stats.rs`, not a parallel collector.
  Writer-thread creation is fallible: `TelemetryWriter::new` returns `anyhow::Result`,
  propagated through `spawn_telemetry_sink` to `main` as a contextual startup error,
  never a panic. Once started, filesystem publish failures remain best-effort warnings.
- **`bytes_sent_total` (ADR-002)** is additive at both scopes, counted in **bytes** (no
  ×8), counted at the same call site as `bitrate_bps`, and monotonic for the process
  lifetime: it does not reset on a per-link socket replacement and does not regress
  when a SIGHUP reload drops a link (the bond figure is a delta-banking accumulator,
  `SessionBytes` in `src/stats.rs`, not a sum of the live links). `schema_version` stays
  `1`. Absent means unknown, never zero.
- **ADR-003 telemetry echo: four OPTIONAL additive fields, `schema_version` stays 1.**
  Per connection `iface` and `link_id` (echoed from the sidecar, never minted here); top
  level `bind_map_status {state: active|absent|degraded, reason?}` (seven frozen
  reasons) and `disposition {state: mapped|retained_last_valid|legacy_unique_only|
  startup_collision_excluded, collisions?}`. The top-level pair is always present (an
  unmapped run reads `absent` / `legacy_unique_only`); the per-connection pair and
  `reason`/`collisions` are omitted (never `null`, never `""`) when they do not apply, so
  an unmapped run's document is the pre-ADR-003 producer's plus the top-level pair.
  `schema_version` names the shape of the REQUIRED fields;
  never bump it for an additive field. Types are projected from `src/bind_map/report.rs`;
  do not introduce a parallel status type.
- **Bind observation: one OPTIONAL per-connection field, Linux only, `schema_version`
  stays 1** (owner scope decision 2026-11-29, "Extend SRTLA"). A mapped socket whose
  `SO_BINDTODEVICE` device, source IP and non-zero port read back as requested, and
  whose interface's `/proc/thread-self/net/dev_snmp6/<iface>` key is identical before
  and after the bind, carries `bind_observation {generation, dev, inode, ifindex, birth_map?}`
  (decimal strings, after `link_id`). `ifindex` is the index the interface resolved to
  for this bind, so a consumer can check a proc entry it opened after the bind. `generation` is the socket's own
  `BatchUdpSocket` generation; `birth_map` is the sidecar generation under which the link was
  admitted (startup or staged reload), and the link keeps it across later maps it
  survives and across socket rebuilds. The observation is owned by `EgressLifecycle` and retired on every rebind,
  adoption, send fault and interface poll change, so a cached snapshot never shows a
  retired socket's proof. `get_stats` re-stats the proc entry at reply time and omits a
  mismatch; the file and `stats` pushes carry the last unretired hint only. `get_stats`
  alone adds top-level `sender_pid` because the control path is reused across launches.
  The proof uses `stat`, never a descriptor, so it cannot take a socket's slot under
  descriptor pressure. Unmapped, non-Linux or unverifiable links omit the field. It is
  evidence for a consumer that holds the adapter itself, not identity. `src/net/egress.rs`,
  `src/sender/connections.rs`, `src/stats.rs`.
- **Fixtures.** `tests/fixtures/*.json` are the producer goldens, written by
  `tests/telemetry_fixtures.rs` (regenerate deliberately with
  `UPDATE_GOLDEN=1 cargo test --test telemetry_fixtures`). `telemetry-legacy-producer.json`
  is the frozen pre-ADR-003 document and is never regenerated. The TypeScript reader and
  its copies of these fixtures live in CeraUI, not here.
- **`--bind-map <path>` (ADR-003) is additive and never required.** `BIND_IPS_FILE`
  stays byte-unchanged; the sidecar is a separate versioned JSON file describing it
  **positionally** (`{schema_version, generation, ips_file_sha256}` header, rows of
  `{link_id, ip, iface, id_path?}`). Absent `--bind-map` means byte-identical legacy
  behavior, pinned by `a_legacy_invocation_without_bind_map_produces_byte_identical_output`
  (`tests/bind_map_contract.rs`). A hash mismatch is retried (5 × 400 ms, 2 s ceiling)
  and then fails open, duplicate-safe: at startup a same-IP collision group keeps one
  deterministic representative and reports the rest excluded; on a valid-to-degraded
  reload the last valid mapped pool is retained. A mapped link binds with
  `SO_BINDTODEVICE` **and** `bind(ip, 0)` (`DeviceBinder`, `src/net/socket.rs`); an
  unmapped link takes `SourceIpBinder` verbatim. Full contract:
  `docs/adr/ADR-003-bind-map-contract.md`.
- **Link identity is `link_id`; `(ip, iface)` is only the socket key**
  (`src/net/spec.rs`). Anything that must survive a reload, reorder, reconnect, or
  interface move keys on `link_id`. A reload that moves a `link_id` to a different
  socket key recreates the socket and the registration rather than carrying
  interface-scoped state across (`src/sender/connections.rs`).
- **The interface is re-resolved by name every housekeeping tick.** A changed ifindex
  forces a rebind; a vanished interface puts the link in a `removed` state; an
  `ENODEV` send does the same from the data path. When the name resolves again the
  link rebinds without waiting for a reload (decided 2026-11-30: the old socket still
  names the departed interface and carried nothing). Per-interface
  default-route presence is observed read-only in the link's own family
  (`/proc/net/route`, or `/proc/net/ipv6_route` for an IPv6 source, where a reject
  default counts as none) and reported on
  its own axis (a lost route is a `WARN`, a regained one an `INFO`; `Unknown` crossings
  are silent). No policy routing is ever installed. `src/net/egress.rs`,
  `src/net/route.rs`, `src/sender/egress_tick.rs`.
- **A `SIGHUP` with `--bind-map` runs the sidecar read off the forwarding loop**
  (`src/sender/links.rs`), because a retried mismatch could otherwise stall forwarding
  for up to 2 s. The read runs on the blocking pool: the runtime has one thread, and a
  synchronous file read held up by slow storage would stall it. Overlapping reads can
  finish out of order, so each is numbered and one that finishes after a newer read was
  adopted is dropped, and the generation rule is checked at adoption against the mapping
  applied by then. Adoption, not readiness, fences older work. A rejected read
  cannot replay configured rows on a mapped bond; a coherent replacement only
  commits after all required sockets open (ADR-003 §§4.3, 6). Without `--bind-map`,
  SIGHUP is upstream's best-effort reload plus the guard below.
- An applied plain or mapped reload that keeps a usable uplink in the established group
  starts that group's REG2 on each new socket at apply time, without waiting
  for a housekeeping refresh or blocking forwarding on writability. Pending
  sends are bounded and apply only to the same map, group and socket. A staged
  handoff's other replacements start the same way once the first one commits.
  Initial group registration and normal retries keep their existing send paths.
- A mapped reload that drops a registered link waits for a staged replacement to
  register or a kept link to echo a keepalive sent after the request, else it is refused
  (ADR-003 §6).
- **IP-list reload (`SIGHUP`)** keeps surviving uplinks' sockets and registrations (no
  re-handshake) and rebuilds the pool in file order. A reload resolving to zero valid
  source IPs is refused with a specific log and the stream keeps running on the
  existing links (`src/sender/reload.rs`). Best-effort staging also refuses a
  nonempty list when no link survives and no socket opens, before changing the
  pool or publishing a new disposition (`src/sender/connections.rs`).
- **Receiver address per family (upstream `5a9ae03`, `208fb98`, `46d3c99`).** The
  receiver name is looked up once for the bond, and each uplink dials the first answer in
  its own address family; an uplink whose family the answers lack is not dialed. A reload
  pins new uplinks to the bond's current address in their family and looks up only a
  family the bond has no address in. This lookup must not stall forwarding or mutate the
  live pool while it is pending. A superseded reload, changed receiver pins or an
  actual receiver re-home cannot dial from the obsolete answer. Ordinary first
  REG2 establishes the group without moving the receiver and does not invalidate
  an otherwise current answer. A re-home whose answer lacks a family drops that
  family's uplinks until the next reload, and an answer no uplink can reach is refused.
  Every send uses `ConnIo.remote`, even if the replacement bind failed and the
  socket predates the move. Reads remain unconnected.
  Only after all current addresses disappear and a move is allowed, prefer
  untried answers within each family. Keep one entry per departed address
  across missing answers. A registered link or an empty pool clears that
  history. The minimum interval between lookup claims remains 60 seconds.
  Reordering alone never triggers a move.
  A failed lookup at startup dials nothing and waits for `SIGHUP` (fork behaviour, no
  crash loop). An IPv4-mapped source (`::ffff:a.b.c.d`) counts as IPv4: it gets an IPv4
  socket bound to the plain address by both the source-IP and the device binder, and
  keeps its written form as identity and label (`src/net/socket.rs`,
  `src/sender/connections.rs`). A host callback binder still receives the written
  address and must normalise it itself if it binds an address.
- **The local listener is pinned to one encoder source (upstream `c1327dc`).** The pin
  is the full source address and port. Datagrams from any other source are dropped,
  including the same encoder after a port change mid-stream; another source takes the
  pin over only with an SRT caller induction after the pinned source has been silent for
  at least 1000 ms (`src/sender/client_pin.rs`). A new session resets the sender's ACK
  state (upstream `fdded82`). CeraUI's encoder sends from one socket. `--listen-addr`
  (upstream) defaults to `::`, the fork's previous bind; CeraUI does not pass it.
- **The control socket is chmodded to 0600 right after bind** and never replaces a path
  that is not a socket (upstream `5ab397a`); a consumer connects as the sender's user,
  and the socket belongs in a private directory (`docs/CONTROL_PROTOCOL.md`). CeraUI
  spawns the sender and connects as the same user. Request lines are capped at 64 KiB,
  subscriptions at 64, and a connection can only unsubscribe its own ids (upstream
  `4734f01`, `aab1f0c`, `915b309`).
- **IPs-file lines may carry an optional upstream weight, `<ip> <weight>`** (integer
  1..10, used in classic mode only). CeraUI's bare-IP lines read as weight 1. One shared
  parser (`parse_ip_line`, `src/sender/reload.rs`) serves startup, `SIGHUP`, `--dry-run`
  and bind-map coherence (`src/bind_map/parser.rs`). Weight is not link identity: it is
  outside the socket key, and a weight-only reload keeps the registration.
- **`--config <toml>` is upstream's flag.** It is read once at startup and validated by
  `--dry-run` (an unknown key or a parse failure exits non-zero). CeraUI does not pass
  it. `src/toml_config.rs`, `tests/cli_surface.rs`.
- **`get_stats` and `stats` links gain upstream's additive `weight` field**
  (`src/stats.rs`). The ADR-001 `--stats-file` document does not carry it.
- **`get_stats` and `stats` links carry per-link arrival reports**
  (`data_packets_queued_total`, `srtla_ack_entries_total`, `last_srtla_ack_age_ms`,
  `srtla_ack_epoch`; `src/stats.rs`, "Arrival reports per link" in
  `docs/CONTROL_PROTOCOL.md`). Unlike `bytes_sent_total` the totals belong to one
  connection object: a link a reload removes and adds again starts at 0 under a new
  epoch, and a socket replacement keeps the totals but starts a new epoch and clears the
  age. Consumers key deltas by `link_id` and compare only equal epochs. They are
  receiver arrival reports, not goodput. The `--stats-file` document does not carry
  them. `src/tests/connection/link_arrival_tests.rs`, `tests/netns_arrival_reports.rs`.
- **Empty start is not fatal.** A missing, empty, or all-invalid `BIND_IPS_FILE` at
  startup binds the local listener, starts with an empty uplink pool, and waits for a
  `SIGHUP`. It must never crash-loop the device. `tests/signal_parity.rs`.
- **Startup bind ordering.** The local `SRT_LISTEN_PORT` listener is bound before the
  IP list is read and before any uplink is dialed, because CeraUI dials that port
  immediately after spawn with no readiness handshake. Never move the bind below uplink
  setup. `tests/startup_bind_ordering.rs`. The `SIGHUP`, `SIGTERM` and `SIGINT` handlers
  are installed before that bind, ahead of the IP-list read, the receiver lookup and the
  uplink dials. A `SIGTERM`/`SIGINT` during those steps exits `0` without waiting for the
  IP-list read (on the blocking pool) or the receiver lookup to finish; at exit such a
  blocked read or lookup gets `BLOCKING_SHUTDOWN_GRACE` (1 s, `src/main.rs`). Each
  uplink's local socket setup does not wait on the network, and the dial loop yields after
  each uplink, so a signal the runtime has already seen is handled before the next uplink is set up. A
  `SIGHUP` becomes a reload once the main loop runs. Once "listening for SRT" is logged,
  signals are safe to send. `tests/signal_shutdown.rs`.
- **Clean shutdown (`SIGTERM`/`SIGINT`)** exits `0` well inside CeraUI's 10 s SIGKILL
  window and unlinks the stats file. Blocking work still running at exit, such as a
  bind-map reload stuck on slow storage, gets 1 s and no more (`src/main.rs`).
  `tests/signal_parity.rs`, `tests/signal_shutdown.rs`.
- **NAT-keepalive control padding.** Every control-plane send (keepalive, REG1/REG2)
  is zero-padded to at least `MIN_CONTROL_PKT_LEN = 32` bytes
  (`crates/srtla-protocol/src/constants.rs`, applied in `src/sender/uplink.rs`), parity
  with the C `pad_sendto`. DATA is never padded.
- **`--conn-timeout-ms` is upstream's flag; CeraUI passes `15000`.** Upstream's default
  is `CONN_TIMEOUT = 5` s (`crates/srtla-protocol/src/constants.rs`), clamped to
  `1000..=60000` ms and also settable at runtime via `set_conn_timeout`. The 15 s value
  that matches the receiver's `CONN_TIMEOUT` is **not baked into the binary**; the CeraUI
  package sets it on the command line. Do not change the constant here.
- **Re-home and stall deselect are upstream defaults, ON.** The command line
  takes precedence over TOML `no_rehome` and `no_stall_deselect`. `--no-rehome` and
  `--no-stall-deselect` are the opt-outs. Neither is a CERALIVE experimental flag; they
  are upstream behavior and are documented by upstream's README sections below.
- **`-v/--version`** is operator-visible (CeraUI renders it in Settings → Versions).
  Shape: `<version> [(<branch>@<hash>[-dirty])] [srtla_send]`; the parenthetical is
  omitted, not placeholdered, when there is no git context. `src/version.rs`.
- **Packet admission.** Exclude links without room for the current packet
  before scoring, including priority overrides. Keep 256 media slots and 32
  additional control slots. An advancing cumulative ACK retires a tracked
  retransmission even behind a blocked chunk. Preserve never-offered originals
  and untracked probes. Do not credit a refused write as in flight.
  A full queue can redirect a packet, not transfer the Enhanced carrier role,
  reset its hold or trigger a quality rejoin ramp.
- **Registration.** A transiently blocked REG1 starts no reply timeout.
  Retry an unsent initial REG2 with its original probe ID and socket generation
  before the original deadline. Measure from transmission and grant no REG3.
  An unsent or failed group join grants no REG3 and revokes only a grant newly
  armed by that attempt, preserving any pre-existing same-ID request. Accepting
  a REG2 with a different full group ID clears prior-group REG3 grants and
  deferred writes, while reissuing the same ID preserves them. A late REG_NGP
  cannot preempt a queued or freshly-broadcast REG2 while waiting for REG3, and
  confirming a group with REG3 clears any competing group-start state. An
  addition to an admitted group with no answering link also starts one
  immediate, independently polled REG2 at apply time; group admission clears on
  group-ID replacement or re-home until REG3 confirms the new ID. A newer
  valid plain IP list cancels a pending reload join just like an adopted bind-map
  read. Retry the affected member on socket readiness, with the existing
  housekeeping tick as fallback. A successful broadcast recipient does not need
  another request.
- **Scheduling modes are upstream's two:** `classic` and `enhanced` (default). No other
  value is accepted, pinned by `mode_accepts_only_the_upstream_value_set`.

