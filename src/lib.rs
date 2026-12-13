mod events;
mod local;
mod model;
mod tls;
mod truenas;

use std::{env, path::PathBuf};

use anyhow::{Context, Result, bail, ensure};
use feno_plugin_sdk::{
    ToolPlugin,
    events::{CursorCodec, now_ms},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::{
    local::Local,
    model::{Dataset, Disk},
    truenas::{ApiMode, TrueNas},
};

const MAX_BYTES: usize = 8 * 1024 * 1024;

pub struct Storage {
    local: Option<Local>,
    nas: Option<TrueNas>,
    allow_writes: bool,
    cursors: CursorCodec,
}

impl Storage {
    pub fn from_env() -> Result<Self> {
        let backend = optional_env("STORAGE_BACKEND")?;
        let url = optional_env("TRUENAS_URL")?;
        let local = match backend.as_deref().unwrap_or("auto") {
            "auto" | "local" | "both" => {
                let state_dir = optional_env("STORAGE_SMART_STATE_DIR")?.map(PathBuf::from);
                ensure!(
                    state_dir.as_ref().is_none_or(|path| path.is_absolute()),
                    "STORAGE_SMART_STATE_DIR must be absolute"
                );
                let local = Local::discover(state_dir);
                (backend.as_deref().is_some_and(|mode| mode != "auto") || local.available())
                    .then_some(local)
            }
            "truenas" => None,
            _ => bail!("invalid STORAGE_BACKEND: expected auto, local, truenas or both"),
        };
        let nas = match backend.as_deref().unwrap_or("auto") {
            "local" => None,
            "auto" if url.is_none() => None,
            _ => {
                let url = url.context("TRUENAS_URL is required for the TrueNAS backend")?;
                let key = optional_env("TRUENAS_API_KEY")?
                    .context("TRUENAS_API_KEY is required for the TrueNAS backend")?;
                let ca = optional_env("TRUENAS_CA_CERT_PATH")?.map(PathBuf::from);
                let pin = optional_env("TRUENAS_TLS_SHA256_FINGERPRINT")?;
                let mode = match optional_env("TRUENAS_API_MODE")?
                    .as_deref()
                    .unwrap_or("rest")
                {
                    "rest" => ApiMode::Rest,
                    "jsonrpc" => ApiMode::Rpc,
                    _ => bail!("invalid TRUENAS_API_MODE: expected rest or jsonrpc"),
                };
                Some(TrueNas::new(
                    &url,
                    key,
                    mode,
                    ca.as_deref(),
                    pin.as_deref(),
                )?)
            }
        };
        ensure!(
            local.is_some() || nas.is_some(),
            "no storage backend detected; set STORAGE_BACKEND explicitly"
        );
        let allow_writes = optional_env("STORAGE_ALLOW_WRITES")?.as_deref() == Some("true");
        let key = optional_env("STORAGE_CURSOR_KEY")?;
        let mut generated = [0; 32];
        let key = match key.as_deref() {
            Some(key) => key.as_bytes(),
            None => {
                getrandom::fill(&mut generated)
                    .map_err(|_| anyhow::anyhow!("cannot generate storage cursor signing key"))?;
                &generated
            }
        };
        let scope = json!([
            "storage/v1",
            local.is_some(),
            nas.as_ref().map(TrueNas::origin)
        ]);
        Ok(Self {
            local,
            nas,
            allow_writes,
            cursors: CursorCodec::new(key)?.scoped(scope.to_string()),
        })
    }

    async fn write(&self, args: WriteArgs) -> Result<Value> {
        ensure!(
            self.allow_writes,
            "PERMISSION_DENIED: set STORAGE_ALLOW_WRITES=true on the host to enable storage writes"
        );
        let (source, target) = match args.target.split_once(':') {
            Some(("local", target)) => ("local", target),
            Some(("truenas", target)) => ("truenas", target),
            _ if self.local.is_some() && self.nas.is_some() => {
                bail!("target must start with local: or truenas: when both backends are enabled")
            }
            _ if self.local.is_some() => ("local", args.target.as_str()),
            _ => ("truenas", args.target.as_str()),
        };
        let components = target.split('/');
        ensure!(
            target.len() <= 255
                && (matches!(args.action, Action::Snapshot) || !target.contains('/'))
                && components.into_iter().all(|part| {
                    part.as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_alphanumeric)
                        && part
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
                })
                && target
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphabetic),
            "invalid ZFS target"
        );
        let snapshot = match (args.action, args.snap_suffix) {
            (Action::Snapshot, Some(suffix)) => {
                ensure!(
                    !suffix.is_empty()
                        && suffix.len() <= 64
                        && suffix
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte)),
                    "invalid snapshot suffix"
                );
                Some(format!("feno-{suffix}"))
            }
            (Action::Snapshot, None) => Some(format!("feno-{}", now_ms())),
            (Action::StartScrub, None) => None,
            (Action::StartScrub, Some(_)) => bail!("snap_suffix is valid only for snapshot"),
        };
        // fenod applies require_approval before invoking this tool. There is no
        // client-provided approval override. Route to exactly one backend.
        let result = if source == "local" {
            self.local
                .as_ref()
                .context("local backend is not enabled")?
                .write(args.action, target, snapshot.as_deref())
                .await?
        } else {
            self.nas
                .as_ref()
                .context("TrueNAS backend is not enabled")?
                .write(args.action, target, snapshot.as_deref())
                .await?
        };
        Ok(json!({"backend": source, "target": target, "result": result}))
    }
}

#[feno_plugin_sdk::async_trait]
impl ToolPlugin for Storage {
    fn tools(&self) -> Vec<Value> {
        tools()
    }

    async fn call(&self, name: &str, arguments: Value) -> Result<Value> {
        match name {
            "list_pools_and_vdevs" => {
                parse_args::<Empty>(arguments)?;
                let (local, nas) = tokio::join!(
                    async {
                        if let Some(local) = &self.local {
                            Some(local.pools().await)
                        } else {
                            None
                        }
                    },
                    async {
                        if let Some(nas) = &self.nas {
                            Some(nas.pools().await)
                        } else {
                            None
                        }
                    },
                );
                sources(local, nas)
            }
            "check_disks_smart" => {
                let args: DiskArgs = parse_args(arguments)?;
                ensure!(
                    args.disk_filter
                        .as_ref()
                        .is_none_or(|filter| filter.len() <= 128),
                    "disk_filter is too long"
                );
                let (local, nas) = tokio::join!(
                    async {
                        if let Some(local) = &self.local {
                            Some(local.disks().await)
                        } else {
                            None
                        }
                    },
                    async {
                        if let Some(nas) = &self.nas {
                            Some(nas.disks().await)
                        } else {
                            None
                        }
                    },
                );
                let filter = args.disk_filter.as_deref().map(str::to_ascii_lowercase);
                let select = |mut disks: Vec<Disk>| {
                    disks.retain(|disk| {
                        disk.matches(filter.as_deref())
                            && (!args.problems_only || disk.has_problem())
                    });
                    disks
                };
                sources(
                    local.map(|result| result.map(select)),
                    nas.map(|result| result.map(select)),
                )
            }
            "list_datasets_and_snapshots" => {
                let args: DatasetArgs = parse_args(arguments)?;
                let now = now_ms() / 1000;
                let (local, nas) = tokio::join!(
                    async {
                        if let Some(local) = &self.local {
                            Some(local.datasets(now).await)
                        } else {
                            None
                        }
                    },
                    async {
                        if let Some(nas) = &self.nas {
                            Some(nas.datasets(now).await)
                        } else {
                            None
                        }
                    },
                );
                sources(
                    local.map(|result| result.map(|rows| args.select(rows))),
                    nas.map(|result| result.map(|rows| args.select(rows))),
                )
            }
            "list_nas_alerts_and_shares" => {
                parse_args::<Empty>(arguments)?;
                let nas = self
                    .nas
                    .as_ref()
                    .context("TrueNAS backend required for NAS alerts and shares")?;
                Ok(json!({"truenas": nas.nas().await?}))
            }
            "create_zfs_snapshot_or_scrub" => self.write(parse_args(arguments)?).await,
            _ => bail!("unknown storage tool"),
        }
    }
}

fn sources<T: Serialize>(local: Option<Result<T>>, nas: Option<Result<T>>) -> Result<Value> {
    let mut result = serde_json::Map::new();
    let mut errors = Vec::new();
    for (source, value) in [("local", local), ("truenas", nas)] {
        if let Some(value) = value {
            match value {
                Ok(value) => {
                    result.insert(source.into(), serde_json::to_value(value)?);
                }
                Err(error) => errors.push((source, error.to_string())),
            }
        }
    }
    ensure!(
        !result.is_empty(),
        "{}",
        errors
            .iter()
            .map(|(source, error)| format!("{source}: {error}"))
            .collect::<Vec<_>>()
            .join("; ")
    );
    if !errors.is_empty() {
        result.insert(
            "errors".into(),
            json!(
                errors
                    .into_iter()
                    .collect::<std::collections::BTreeMap<_, _>>()
            ),
        );
    }
    Ok(Value::Object(result))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskArgs {
    disk_filter: Option<String>,
    #[serde(default)]
    problems_only: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum SortBy {
    Used,
    Refer,
    QuotaPct,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DatasetArgs {
    pool: Option<String>,
    dataset_prefix: Option<String>,
    sort_by: Option<SortBy>,
}

impl DatasetArgs {
    fn select(&self, mut rows: Vec<Dataset>) -> Vec<Dataset> {
        rows.retain(|row| {
            self.pool
                .as_ref()
                .is_none_or(|pool| row.name.split('/').next() == Some(pool))
                && self
                    .dataset_prefix
                    .as_ref()
                    .is_none_or(|prefix| row.name.starts_with(prefix))
        });
        rows.sort_by(|a, b| {
            let order = match self.sort_by {
                Some(SortBy::Used) => b.used_bytes.cmp(&a.used_bytes),
                Some(SortBy::Refer) => b.referenced_bytes.cmp(&a.referenced_bytes),
                Some(SortBy::QuotaPct) => b
                    .quota_pct
                    .partial_cmp(&a.quota_pct)
                    .unwrap_or(std::cmp::Ordering::Equal),
                None => std::cmp::Ordering::Equal,
            };
            order.then_with(|| a.name.cmp(&b.name))
        });
        rows
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Action {
    Snapshot,
    StartScrub,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteArgs {
    action: Action,
    target: String,
    snap_suffix: Option<String>,
}

pub fn tools() -> Vec<Value> {
    fn tool(
        name: &str,
        description: &str,
        properties: Value,
        required: &[&str],
        read: bool,
    ) -> Value {
        json!({"name": name, "description": description,
            "inputSchema": {"type": "object", "properties": properties, "required": required, "additionalProperties": false},
            "annotations": {"readOnlyHint": read, "destructiveHint": false}})
    }
    vec![
        tool(
            "list_pools_and_vdevs",
            "Pool health, space, scrub and vdev error counters.",
            json!({}),
            &[],
            true,
        ),
        tool(
            "check_disks_smart",
            "Disk SMART health and wear.",
            json!({
                "disk_filter": {"type": "string", "maxLength": 128, "description": "Name, model or serial substring"},
                "problems_only": {"type": "boolean", "default": false}
            }),
            &[],
            true,
        ),
        tool(
            "list_datasets_and_snapshots",
            "Dataset usage, quotas and snapshot space and age.",
            json!({
                "pool": {"type": "string"}, "dataset_prefix": {"type": "string"},
                "sort_by": {"enum": ["used", "refer", "quota_pct"]}
            }),
            &[],
            true,
        ),
        tool(
            "list_nas_alerts_and_shares",
            "TrueNAS alerts, replication and SMB/NFS health.",
            json!({}),
            &[],
            true,
        ),
        tool(
            "create_zfs_snapshot_or_scrub",
            "Create a Feno snapshot or start a scrub with fenod approval.",
            json!({
                "action": {"enum": ["snapshot", "start_scrub"]},
                "target": {"type": "string", "description": "Pool or dataset; prefix local: or truenas: in both mode"},
                "snap_suffix": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,64}$"}
            }),
            &["action", "target"],
            false,
        ),
    ]
}

fn parse_args<T: DeserializeOwned>(value: Value) -> Result<T> {
    ensure!(value.is_object(), "arguments must be an object");
    serde_json::from_value(value).map_err(|_| anyhow::anyhow!("invalid arguments"))
}

fn optional_env(name: &str) -> Result<Option<String>> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(error).with_context(|| format!("invalid {name}")),
    }
}
