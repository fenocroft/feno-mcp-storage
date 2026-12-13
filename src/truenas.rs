use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use futures_util::{SinkExt, StreamExt, stream};
use reqwest::{Client, StatusCode, Url};
use serde_json::{Value, json};
use tokio::{net::TcpStream, time::timeout};
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};

use crate::{
    Action, MAX_BYTES,
    model::{
        Dataset, Disk, Pool, Snapshots, Vdev, date, decimal, number, percent, text, timestamp,
    },
    tls,
};

const TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) struct TrueNas {
    url: Url,
    key: String,
    transport: Transport,
}

enum Transport {
    Rest(Client),
    Rpc(Arc<rustls::ClientConfig>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApiMode {
    Rest,
    Rpc,
}

#[derive(Debug)]
struct Unsupported;

impl std::fmt::Display for Unsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TrueNAS API method unavailable")
    }
}

impl std::error::Error for Unsupported {}

impl TrueNas {
    pub fn new(
        url: &str,
        key: String,
        mode: ApiMode,
        ca: Option<&Path>,
        pin: Option<&str>,
    ) -> Result<Self> {
        let mut url = Url::parse(url).map_err(|_| anyhow::anyhow!("invalid TRUENAS_URL"))?;
        ensure!(
            url.scheme() == "https"
                && url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.path() == "/"
                && url.query().is_none()
                && url.fragment().is_none(),
            "TRUENAS_URL must be a bare HTTPS origin"
        );
        ensure!(
            !key.is_empty() && key.len() <= 1024 && key.bytes().all(|c| c.is_ascii_graphic()),
            "invalid TRUENAS_API_KEY"
        );
        let config = tls::config(ca, pin)?;
        let transport = match mode {
            ApiMode::Rest => Transport::Rest(
                Client::builder()
                    .https_only(true)
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .retry(reqwest::retry::never())
                    .timeout(TIMEOUT)
                    .tls_backend_preconfigured(config)
                    .build()?,
            ),
            ApiMode::Rpc => {
                url.set_scheme("wss")
                    .map_err(|()| anyhow::anyhow!("invalid TrueNAS WebSocket origin"))?;
                url.set_path("/api/current");
                Transport::Rpc(Arc::new(config))
            }
        };
        Ok(Self {
            url,
            key,
            transport,
        })
    }

    pub fn origin(&self) -> &str {
        self.url.as_str()
    }

    async fn get(
        &self,
        path: &str,
        method: &str,
        query: &[(&str, &str)],
        args: Value,
    ) -> Result<Value> {
        match &self.transport {
            Transport::Rest(client) => {
                let url = self.url.join(&format!("api/v2.0/{path}"))?;
                self.rest(client.get(url).query(query), method).await
            }
            Transport::Rpc(config) => self.rpc(config, method, args).await,
        }
    }

    async fn post(&self, path: &str, method: &str, body: Value, args: Value) -> Result<Value> {
        match &self.transport {
            Transport::Rest(client) => {
                let url = self.url.join(&format!("api/v2.0/{path}"))?;
                self.rest(client.post(url).json(&body), method).await
            }
            Transport::Rpc(config) => self.rpc(config, method, args).await,
        }
    }

    async fn rest(&self, request: reqwest::RequestBuilder, method: &str) -> Result<Value> {
        let mut response = request
            .bearer_auth(&self.key)
            .send()
            .await
            .map_err(|error| {
                anyhow::anyhow!(
                    "TrueNAS {method} transport failed: {}",
                    transport_error(&error)
                )
            })?;
        let status = response.status();
        if matches!(
            status,
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ) {
            return Err(Unsupported.into());
        }
        ensure!(
            status.is_success(),
            "TrueNAS {method} returned HTTP {status}"
        );
        if status == StatusCode::NO_CONTENT {
            return Ok(Value::Null);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| anyhow::anyhow!("TrueNAS {method} response interrupted"))?
        {
            ensure!(
                body.len() + chunk.len() <= MAX_BYTES,
                "TrueNAS response exceeds size limit"
            );
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).with_context(|| format!("invalid TrueNAS {method} response"))
    }

    async fn rpc(
        &self,
        config: &Arc<rustls::ClientConfig>,
        method: &str,
        args: Value,
    ) -> Result<Value> {
        timeout(TIMEOUT, async {
            let limits = WebSocketConfig::default()
                .max_message_size(Some(MAX_BYTES))
                .max_frame_size(Some(MAX_BYTES));
            let (mut socket, _) = connect_async_tls_with_config(
                self.url.as_str(),
                Some(limits),
                false,
                Some(Connector::Rustls(config.clone())),
            )
            .await
            .map_err(|_| {
                anyhow::anyhow!("TrueNAS WebSocket connection or TLS verification failed")
            })?;
            let authenticated =
                rpc_call(&mut socket, 1, "auth.login_with_api_key", json!([self.key])).await?;
            ensure!(
                authenticated == true,
                "TrueNAS API key authentication rejected"
            );
            let result = rpc_call(&mut socket, 2, method, args).await;
            let _ = socket.close(None).await;
            result
        })
        .await
        .with_context(|| format!("TrueNAS {method} timed out"))?
    }

    pub async fn pools(&self) -> Result<Vec<Pool>> {
        let rows = self.get("pool", "pool.query", &[], json!([])).await?;
        array(&rows)?
            .iter()
            .map(|row| {
                let name = text(&row["name"]).context("TrueNAS pool has no name")?;
                let state = text(&row["status"]).context("TrueNAS pool has no status")?;
                let size_bytes = number(&row["size"]);
                let allocated_bytes = number(&row["allocated"]).or_else(|| number(&row["used"]));
                let mut pool = Pool {
                    name,
                    state,
                    size_bytes,
                    allocated_bytes,
                    free_bytes: number(&row["free"]).or_else(|| number(&row["available"])),
                    capacity_pct: decimal(&row["capacity"])
                        .or_else(|| percent(allocated_bytes, size_bytes)),
                    fragmentation_pct: decimal(&row["fragmentation"]),
                    ..Pool::default()
                };
                let scan = &row["scan"];
                if scan["function"] == "SCRUB" && scan["state"] == "FINISHED" {
                    pool.last_scrub_at = timestamp(&scan["end_time"]).and_then(date);
                    // bytes_processed is scan volume, not the bytes that ZFS repaired.
                    pool.last_scrub_repaired_bytes = number(&scan["bytes_repaired"]);
                }
                if let Some(groups) = row["topology"].as_object() {
                    for (group, children) in groups {
                        read_vdevs(children, group, &mut pool.vdevs, 0)?;
                    }
                }
                Ok(pool)
            })
            .collect()
    }

    pub async fn disks(&self) -> Result<Vec<Disk>> {
        let rows = self.get("disk", "disk.query", &[], json!([])).await?;
        let rows: Vec<_> = array(&rows)?
            .iter()
            .map(|row| {
                let name = row["name"]
                    .as_str()
                    .filter(|name| {
                        name.len() <= 128
                            && !name.is_empty()
                            && name
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || b"_+-".contains(&c))
                    })
                    .context("TrueNAS disk has invalid name")?;
                Ok((name.to_owned(), row.clone()))
            })
            .collect::<Result<_>>()?;
        ensure!(rows.len() <= 256, "too many TrueNAS SMART devices");
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let names: Vec<_> = rows.iter().map(|(name, _)| name.as_str()).collect();
        let temperature = match &self.transport {
            Transport::Rest(_) => {
                let result = self
                    .post(
                        "disk/temperatures",
                        "disk.temperatures",
                        json!({"names": names, "options": {"powermode": "STANDBY"}}),
                        Value::Null,
                    )
                    .await;
                match result {
                    // Current REST versions renamed the field. Both methods read telemetry only.
                    Err(_) => {
                        self.post(
                            "disk/temperatures",
                            "disk.temperatures",
                            json!({"name": names}),
                            Value::Null,
                        )
                        .await
                    }
                    result => result,
                }
            }
            Transport::Rpc(_) => {
                self.post(
                    "disk/temperatures",
                    "disk.temperatures",
                    Value::Null,
                    json!([names]),
                )
                .await
            }
        }
        .ok();
        // Probe the first disk to learn whether this firmware exposes the legacy method.
        let first = self.disk_attributes(&rows[0].0).await;
        let unsupported = first
            .as_ref()
            .err()
            .is_some_and(|err| err.is::<Unsupported>());
        let mut first = Some(first);
        let temperature = temperature.as_ref();
        Ok(stream::iter(rows)
            .map(|(name, row)| {
                let first = first.take();
                async move {
                    let raw = match first {
                        Some(result) => result.ok(),
                        None if unsupported => None,
                        None => self.disk_attributes(&name).await.ok(),
                    };
                    let embedded = row.get("smart").or_else(|| row.get("smart_data"));
                    let raw = embedded
                        .or(raw.as_ref())
                        .filter(|raw| raw.is_array() || raw.is_object());
                    let mut disk = Disk::from_smart(name.clone(), raw.unwrap_or(&Value::Null));
                    disk.model = disk.model.or_else(|| text(&row["model"]));
                    disk.serial = disk.serial.or_else(|| text(&row["serial"]));
                    disk.passed = disk
                        .passed
                        .or_else(|| row["smart_status"]["passed"].as_bool());
                    disk.temperature_c = temperature
                        .and_then(|temps| {
                            decimal(&temps[&name]).or_else(|| decimal(&temps[&name][0]))
                        })
                        .or(disk.temperature_c)
                        .or_else(|| decimal(&row["temperature"]));
                    if raw.is_none() {
                        disk.notice = Some("TrueNAS API did not provide raw SMART attributes");
                    }
                    disk
                }
            })
            .buffered(8)
            .collect()
            .await)
    }

    async fn disk_attributes(&self, name: &str) -> Result<Value> {
        self.post(
            "disk/smart_attributes",
            "disk.smart_attributes",
            json!(name),
            json!([name]),
        )
        .await
    }

    pub async fn datasets(&self, now: u64) -> Result<Vec<Dataset>> {
        let (rows, snapshots) = tokio::try_join!(
            self.get(
                "pool/dataset",
                "pool.dataset.query",
                &[("extra.flat", "true"), ("extra.retrieve_children", "false")],
                json!([[], {"extra": {"flat": true, "retrieve_children": false}}])
            ),
            self.snapshots(),
        )?;
        let mut summary = Snapshots::default();
        for row in array(&snapshots)? {
            let name = row["name"]
                .as_str()
                .or_else(|| row["id"].as_str())
                .context("TrueNAS snapshot has no name")?;
            let props = &row["properties"];
            summary.add(name, number(&props["used"]), timestamp(&props["creation"]));
        }
        let mut datasets: Vec<_> = array(&rows)?
            .iter()
            .map(|row| {
                let mut dataset = Dataset {
                    name: text(&row["name"])
                        .or_else(|| text(&row["id"]))
                        .context("TrueNAS dataset has no name")?,
                    used_bytes: number(&row["used"]),
                    referenced_bytes: number(&row["referenced"]),
                    quota_bytes: number(&row["quota"]).filter(|quota| *quota != 0),
                    compression_ratio: decimal(&row["compressratio"]),
                    snapshot_used_bytes: number(&row["usedbysnapshots"]),
                    ..Dataset::default()
                };
                summary.apply(&mut dataset, now);
                Ok(dataset)
            })
            .collect::<Result<_>>()?;
        if let Transport::Rpc(config) = &self.transport {
            let paths: Vec<_> = datasets
                .iter()
                .filter(|dataset| dataset.referenced_bytes.is_none())
                .map(|dataset| dataset.name.as_str())
                .collect();
            if !paths.is_empty()
                && let Ok(resources) = self
                    .rpc(
                        config,
                        "zfs.resource.query",
                        json!([{
                            "paths": paths, "properties": ["referenced"], "get_source": false
                        }]),
                    )
                    .await
            {
                let referenced: BTreeMap<_, _> = array(&resources)?
                    .iter()
                    .filter_map(|row| {
                        Some((
                            row["name"].as_str()?,
                            number(&row["properties"]["referenced"])?,
                        ))
                    })
                    .collect();
                for dataset in &mut datasets {
                    dataset.referenced_bytes = dataset
                        .referenced_bytes
                        .or_else(|| referenced.get(dataset.name.as_str()).copied());
                }
            }
        }
        Ok(datasets)
    }

    async fn snapshots(&self) -> Result<Value> {
        let query = [("extra.properties", r#"["used","creation"]"#)];
        let args = json!([[], {"extra": {"properties": ["used", "creation"]}}]);
        match self
            .get("zfs/snapshot", "pool.snapshot.query", &query, args.clone())
            .await
        {
            Err(error)
                if error.is::<Unsupported>() && matches!(self.transport, Transport::Rpc(_)) =>
            {
                self.get("zfs/snapshot", "zfs.snapshot.query", &query, args)
                    .await
            }
            result => result,
        }
    }

    pub async fn alerts(&self) -> Result<Vec<Value>> {
        let rows = self.get("alert/list", "alert.list", &[], json!([])).await?;
        Ok(array(&rows)?
            .iter()
            .filter(|row| row["dismissed"] != true)
            .map(|row| {
                json!({
                    "id": text(&row["id"]).or_else(|| text(&row["uuid"])),
                    "level": text(&row["level"]),
                    "class": text(&row["klass"]),
                    "message": text(&row["formatted"]),
                    "created_at": timestamp(&row["datetime"]).and_then(date),
                })
            })
            .collect())
    }

    pub async fn replications(&self) -> Result<Vec<Value>> {
        let rows = self
            .get("replication", "replication.query", &[], json!([]))
            .await?;
        Ok(array(&rows)?
            .iter()
            .map(|row| {
                let state = &row["state"];
                json!({
                    "id": number(&row["id"]), "name": text(&row["name"]),
                    "enabled": row["enabled"].as_bool(), "direction": text(&row["direction"]),
                    "state": text(&state["state"]).or_else(|| text(state)),
                    "job_id": number(&state["job"]["id"]),
                    "updated_at": timestamp(&state["datetime"]).and_then(date),
                })
            })
            .collect())
    }

    pub async fn nas(&self) -> Result<Value> {
        let (alerts, replication, services, smb, nfs, tasks) = tokio::try_join!(
            self.alerts(),
            self.replications(),
            self.get(
                "service",
                "service.query",
                &[],
                json!([[["service", "in", ["cifs", "smb", "nfs"]]]])
            ),
            self.get("sharing/smb", "sharing.smb.query", &[], json!([])),
            self.get("sharing/nfs", "sharing.nfs.query", &[], json!([])),
            self.get(
                "pool/snapshottask",
                "pool.snapshottask.query",
                &[],
                json!([])
            ),
        )?;
        let services: Vec<_> = array(&services)?.iter()
            .filter(|row| matches!(row["service"].as_str(), Some("cifs" | "smb" | "nfs")))
            .map(|row| json!({"service": text(&row["service"]), "state": text(&row["state"]), "enabled": row["enable"].as_bool()})).collect();
        let shares = |rows: &Value| -> Result<Vec<Value>> {
            Ok(array(rows)?.iter().map(|row| json!({
                "id": number(&row["id"]), "name": text(&row["name"]), "path": text(&row["path"]),
                "enabled": row["enabled"].as_bool(), "locked": row["locked"].as_bool(),
            })).collect())
        };
        let tasks: Vec<_> = array(&tasks)?.iter().map(|row| json!({
            "id": number(&row["id"]), "dataset": text(&row["dataset"]),
            "enabled": row["enabled"].as_bool(), "state": text(&row["state"]["state"]).or_else(|| text(&row["state"])),
        })).collect();
        Ok(
            json!({"alerts": alerts, "replication": replication, "services": services,
            "smb_shares": shares(&smb)?, "nfs_shares": shares(&nfs)?, "snapshot_tasks": tasks}),
        )
    }

    pub async fn write(
        &self,
        action: Action,
        target: &str,
        snapshot: Option<&str>,
    ) -> Result<Value> {
        match action {
            Action::Snapshot => {
                let name = snapshot.context("missing snapshot name")?;
                let body = json!({"dataset": target, "name": name, "recursive": false, "vmware_sync": false});
                let args = json!([body]);
                let first = self
                    .post(
                        "zfs/snapshot",
                        "pool.snapshot.create",
                        body.clone(),
                        args.clone(),
                    )
                    .await;
                let result = match first {
                    Err(error)
                        if error.is::<Unsupported>()
                            && matches!(self.transport, Transport::Rpc(_)) =>
                    {
                        self.post("zfs/snapshot", "zfs.snapshot.create", body, args)
                            .await?
                    }
                    other => other?,
                };
                ensure!(
                    result.is_object(),
                    "unexpected TrueNAS snapshot response; verify operation before retrying"
                );
                Ok(json!({"snapshot": format!("{target}@{name}")}))
            }
            Action::StartScrub => {
                let result = self
                    .post(
                        "pool/scrub/scrub",
                        "pool.scrub.scrub",
                        json!({"name": target, "action": "START"}),
                        json!([target, "START"]),
                    )
                    .await?;
                ensure!(
                    result.is_null() || result.is_u64() || result == true,
                    "unexpected TrueNAS scrub response; verify operation before retrying"
                );
                Ok(json!({"scrub_requested": true, "job_id": result.as_u64()}))
            }
        }
    }
}

fn transport_error(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "connection or TLS verification failed"
    } else {
        "request failed"
    }
}

async fn rpc_call(
    socket: &mut WebSocketStream<MaybeTlsStream<TcpStream>>,
    id: u64,
    method: &str,
    params: Value,
) -> Result<Value> {
    socket
        .send(Message::text(
            json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string(),
        ))
        .await
        .map_err(|_| anyhow::anyhow!("TrueNAS {method} send failed"))?;
    while let Some(message) = socket.next().await {
        let message =
            message.map_err(|_| anyhow::anyhow!("TrueNAS {method} response interrupted"))?;
        let Message::Text(message) = message else {
            if message.is_close() {
                break;
            }
            if message.is_ping() {
                socket
                    .flush()
                    .await
                    .map_err(|_| anyhow::anyhow!("TrueNAS WebSocket ping response failed"))?;
            }
            continue;
        };
        let value: Value = serde_json::from_str(&message)
            .map_err(|_| anyhow::anyhow!("invalid TrueNAS JSON-RPC response"))?;
        if value["id"].as_u64() != Some(id) {
            continue;
        }
        ensure!(
            value["jsonrpc"] == "2.0",
            "invalid TrueNAS JSON-RPC version"
        );
        if let Some(error) = value.get("error").filter(|error| !error.is_null()) {
            if error["code"] == -32601 {
                return Err(Unsupported.into());
            }
            // Do not propagate remote error data: it may echo credentials or task secrets.
            bail!(
                "TrueNAS {method} failed (JSON-RPC code {})",
                error["code"].as_i64().unwrap_or_default()
            );
        }
        return value
            .get("result")
            .cloned()
            .context("TrueNAS JSON-RPC response missing result");
    }
    bail!("TrueNAS WebSocket closed before the {method} response")
}

fn array(value: &Value) -> Result<&[Value]> {
    value
        .as_array()
        .map(Vec::as_slice)
        .context("expected a TrueNAS API array")
}

fn read_vdevs(children: &Value, parent: &str, out: &mut Vec<Vdev>, depth: u8) -> Result<()> {
    ensure!(depth <= 16, "TrueNAS topology exceeds depth limit");
    for vdev in array(children)? {
        let name = text(&vdev["path"])
            .or_else(|| text(&vdev["name"]))
            .context("TrueNAS vdev has no name")?;
        let path = format!("{parent}/{name}");
        let stats = &vdev["stats"];
        out.push(Vdev {
            path: path.clone(),
            state: text(&vdev["status"])
                .or_else(|| text(&vdev["state"]))
                .unwrap_or_default(),
            read: number(&stats["read_errors"]),
            write: number(&stats["write_errors"]),
            cksum: number(&stats["checksum_errors"]),
        });
        if !vdev["children"].is_null() {
            read_vdevs(&vdev["children"], &path, out, depth + 1)?;
        }
    }
    Ok(())
}
