# feno-mcp-storage

A host-side stdio MCP server for TrueNAS SCALE and local Linux ZFS/SMART. It inventories pools, vdevs, datasets, snapshots, disks and NAS services. Its only write operations are a single dataset snapshot and starting a pool scrub.

## Build and configure

```sh
cargo test --locked
cargo build --locked --release --target x86_64-unknown-linux-musl
./target/x86_64-unknown-linux-musl/release/feno-mcp-storage --tools-json
```

The musl target requires the target's Rust standard library and a musl compiler. `--tools-json` prints the five tool definitions without loading credentials, touching devices or contacting a NAS. CI and the shared release workflow measure schema size with the Fenocroft estimator (compact UTF-8 JSON bytes divided by four, rounded up); the cap is **820**. Releases package static rustls/musl binaries for Linux `x86_64` and `aarch64`.

| Host environment variable | Meaning |
| --- | --- |
| `STORAGE_BACKEND` | `auto` (default), `local`, `truenas`, or `both`. Auto selects TrueNAS if `TRUENAS_URL` is set, and also selects local if a ZFS utility, `smartctl`, a SMART cache, or the Linux ZFS module is present. |
| `STORAGE_ALLOW_WRITES` | Only the exact value `true` enables snapshot and scrub requests. Set this on the host and configure `fenod` approval before exposing the write tool. |
| `STORAGE_SMART_STATE_DIR` | Optional absolute directory of `<device>.json` files containing `smartctl -HjA` JSON; e.g. `sda.json`. Used when live SMART cannot read the device, or on hosts with only the cache. |
| `STORAGE_CURSOR_KEY` | Optional secret of at least 32 bytes. Use a stable, random, per-installation key to resume event cursors across plugin restarts. Otherwise cursors are valid only for the current process. |
| `TRUENAS_URL` | Required for TrueNAS. Bare HTTPS origin, e.g. `https://nas.homelab.local` with optional port. |
| `TRUENAS_API_KEY` | Required for TrueNAS. Use a dedicated service account key with read access to pools, datasets, snapshots, disks/reporting, alerts, replication, SMB/NFS and services. An opt-in write deployment additionally needs snapshot-create and/or scrub-start permissions. API role names vary by firmware. |
| `TRUENAS_API_MODE` | `rest` (default) uses Bearer authentication at `/api/v2.0` for TrueNAS SCALE 24.04/24.10 and compatible firmware. `jsonrpc` uses API-key authentication over WSS `/api/current`, for SCALE 25.04 and later versions supporting `auth.login_with_api_key`. |
| `TRUENAS_CA_CERT_PATH` | Optional PEM certificate bundle that replaces the default Mozilla roots for this connection. |
| `TRUENAS_TLS_SHA256_FINGERPRINT` | Optional exact SHA-256 digest of the leaf certificate's DER, as 64 hex digits or colon-separated octets. When set alone, a matching leaf is the trust anchor. When set with a CA bundle, both the chain and the pin must match. Both modes validate the hostname/IP SAN, validity period and handshake signature. |

Derive the fingerprint from a certificate obtained through a trusted channel: `openssl x509 -in nas-leaf.pem -noout -fingerprint -sha256`. The plugin requires a new fingerprint after leaf rotation. It uses neither HTTP redirects nor environment proxies for TrueNAS.

On Linux, the plugin looks for `zpool`, `zfs` and `smartctl` in the host's absolute `PATH` entries and standard directories. It invokes fixed commands without a shell. Give the `fenod` user only the required device/ZFS access, or deploy a host-managed SMART collector that atomically publishes JSON files in the configured directory. Keep `PATH` and the cache directory under trusted host control. The plugin does not invoke `sudo`, read smartd's native text `.state` files, or infer imported pool status from `/sys/module/zfs`.

### fenod configuration

Merge the agent excerpts into an existing agent. This example uses a TrueNAS-only host (`STORAGE_BACKEND=truenas`) and includes the optional write tool; omit it and the `STORAGE_ALLOW_WRITES` passthrough for a read-only deployment. Set `FENO_TRUENAS_API_KEY`. Set `FENO_STORAGE_CURSOR_KEY` or omit its `env_from_host` mapping.

```toml
[mcp_plugins.storage]
transport = "stdio"
command = "/usr/bin/feno-mcp-storage"
env_passthrough = ["STORAGE_BACKEND", "STORAGE_ALLOW_WRITES", "TRUENAS_URL", "TRUENAS_API_MODE", "TRUENAS_CA_CERT_PATH", "TRUENAS_TLS_SHA256_FINGERPRINT"]
call_timeout_ms = 60000
max_output_bytes = 65536

[mcp_plugins.storage.env_from_host]
TRUENAS_API_KEY = "FENO_TRUENAS_API_KEY"
STORAGE_CURSOR_KEY = "FENO_STORAGE_CURSOR_KEY"

[[agents.mcp]]
plugin = "storage"
expose_tools = ["list_pools_and_vdevs", "check_disks_smart", "list_datasets_and_snapshots", "list_nas_alerts_and_shares", "create_zfs_snapshot_or_scrub"]
readonly_tools = ["list_pools_and_vdevs", "check_disks_smart", "list_datasets_and_snapshots", "list_nas_alerts_and_shares"]

[agents.policy]
require_approval = ["mcp.storage.create_zfs_snapshot_or_scrub"]

[[agents.mcp_events]]
plugin = "storage"
event = "disk.smart_warning"
arguments = { max_temp_c = 55 }
delivery = "poll"
max_run_mode = "readonly"
```

For local use pass through `PATH` or `STORAGE_SMART_STATE_DIR` if needed. Keep the stdio process under `fenod` control: `fenod` enforces `require_approval`; the plugin separately enforces the host write gate and does not accept an approval override in tool arguments.

## Tools

Read results are grouped under `local` and/or `truenas`. In `both` mode, if either backend succeeds, a failed backend is reported under `errors`.

| Tool | Inputs and output |
| --- | --- |
| `list_pools_and_vdevs` | Pool state, space and fragmentation, completed scrub time and bytes repaired when exposed, and vdev `READ`/`WRITE`/`CKSUM` counters. |
| `check_disks_smart` | Optional `disk_filter` substring over name, model or serial; optional `problems_only` (default `false`). Reports SMART assessment, temperature, power-on hours, ATA/SCSI sector or uncorrectable counters, UDMA CRC errors, and NVMe spare, wear and media errors where available. |
| `list_datasets_and_snapshots` | Optional `pool`, `dataset_prefix` and descending `sort_by` (`used`, `refer` or `quota_pct`). Includes consumption, quota percentage, compression, snapshot space and latest snapshot age. |
| `list_nas_alerts_and_shares` | TrueNAS only. Active alerts, replication state, periodic snapshot tasks, SMB/NFS service state and share summaries. |
| `create_zfs_snapshot_or_scrub` | `action` is `snapshot` or `start_scrub`. `target` is a dataset or pool name; prefix it with `local:` or `truenas:` in `both` mode. Snapshot suffixes accept 1–64 ASCII letters, digits, `_` or `-`; the name is `@feno-<suffix>`. Omitting the suffix uses the current Unix time in milliseconds. Snapshot is non-recursive; scrub reports request acceptance, not completion. A timeout can leave an operation in progress; use the read tools to verify before retrying. |

TrueNAS inventory and temperature data are generally available, but firmware versions differ in what else they expose. The legacy SMART method returns ATA attributes only. Unsupported SMART health/counters, referenced space and scrub repair bytes are reported as `null`; scan volume is not treated as repaired bytes. Local Linux provides full SMART fields when supported by the device and driver.

## SEP-3415 events

Each available event supports `events/poll` and `events/stream`. Push subscriptions use the same sampling implementation, with a 15-second interval. The first sample reports pools already outside `ONLINE`, existing vdev errors, and current SMART health, spare and temperature warnings. Existing vdev counts are absolute values; `deltas` contains only increases measured against a prior sample. SMART sector counts need a prior reading before they can trigger an event. Existing TrueNAS alerts and replication failures are baselined silently. Subsequent samples compare against a signed cursor scoped to the event, filter and configured backend; unchanged conditions do not repeat.

| Event | Conditions |
| --- | --- |
| `pool.degraded_or_errors` | A pool is first seen outside `ONLINE` or leaves `ONLINE`; a vdev has existing read/write/checksum errors on first observation or its counters increase. |
| `disk.smart_warning` | Failed SMART assessment, increased reallocated/pending sectors, NVMe spare below threshold, or temperature at or above `max_temp_c` (default 55). |
| `replication_or_alert.failed` | New TrueNAS warning-or-higher alert, or a failed/aborted replication run. |

These are sampled events: brief changes between samples may be missed, and multiple changes to a counter may be reported as one delta. Cursors older than the requested max age (capped at one hour) return `truncated` and establish a new baseline. Permission-limited or unavailable sensors cannot produce deltas for missing fields. Inventory and cursor size limits can reject oversized samples; failed sample reads are retriable with the previous cursor. Acceptance tests exercise the production stdio binary with synthetic TrueNAS TLS/HTTP/WebSocket peers and mock ZFS/SMART commands.
