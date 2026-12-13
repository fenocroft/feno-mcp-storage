use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use time::{PrimitiveDateTime, macros::format_description};
use tokio::{io::AsyncReadExt, process::Command, time::timeout};

use crate::{
    Action, MAX_BYTES,
    model::{Dataset, Disk, Pool, Snapshots, Vdev, date},
};

pub(crate) struct Local {
    zpool: Option<PathBuf>,
    zfs: Option<PathBuf>,
    smartctl: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    zfs_loaded: bool,
}

impl Local {
    pub fn discover(state_dir: Option<PathBuf>) -> Self {
        let path = env::var_os("PATH").unwrap_or_default();
        let dirs: Vec<_> = env::split_paths(&path)
            .filter(|dir| dir.is_absolute())
            .chain(["/usr/sbin", "/sbin", "/usr/bin", "/bin"].map(PathBuf::from))
            .collect();
        let find = |name| dirs.iter().map(|dir| dir.join(name)).find(|p| p.is_file());
        Self {
            zpool: find("zpool"),
            zfs: find("zfs"),
            smartctl: find("smartctl"),
            state_dir,
            zfs_loaded: Path::new("/sys/module/zfs").is_dir(),
        }
    }

    pub fn available(&self) -> bool {
        self.zpool.is_some()
            || self.zfs.is_some()
            || self.smartctl.is_some()
            || self.state_dir.is_some()
            || self.zfs_loaded
    }

    pub fn has_pools(&self) -> bool {
        self.zpool.is_some()
    }

    pub fn has_disks(&self) -> bool {
        self.smartctl.is_some() || self.state_dir.is_some()
    }

    pub async fn pools(&self) -> Result<Vec<Pool>> {
        let Some(zpool) = &self.zpool else {
            bail!(
                "zpool is unavailable (ZFS kernel module loaded: {})",
                self.zfs_loaded
            );
        };
        let (status, list) = tokio::try_join!(
            command(zpool, &["status", "-p"]),
            command(
                zpool,
                &[
                    "list",
                    "-Hp",
                    "-o",
                    "name,size,allocated,free,frag,cap,health"
                ]
            ),
        )?;
        let mut pools = parse_status(&status);
        for line in list.lines() {
            let [name, size, allocated, free, frag, capacity, health] = columns(line)?;
            let pool = pools.entry(name.to_owned()).or_insert_with(|| Pool {
                name: name.to_owned(),
                state: health.to_owned(),
                ..Pool::default()
            });
            pool.size_bytes = size.parse().ok();
            pool.allocated_bytes = allocated.parse().ok();
            pool.free_bytes = free.parse().ok();
            pool.fragmentation_pct = frag.trim_end_matches('%').parse().ok();
            pool.capacity_pct = capacity.trim_end_matches('%').parse().ok();
        }
        Ok(pools.into_values().collect())
    }

    pub async fn datasets(&self, now: u64) -> Result<Vec<Dataset>> {
        let zfs = self.zfs.as_ref().context("zfs is unavailable")?;
        let (datasets, snapshots) = tokio::try_join!(
            command(
                zfs,
                &[
                    "list",
                    "-Hp",
                    "-t",
                    "filesystem,volume",
                    "-o",
                    "name,used,refer,quota,compressratio,usedbysnapshots"
                ]
            ),
            command(
                zfs,
                &["list", "-Hp", "-t", "snapshot", "-o", "name,used,creation"]
            ),
        )?;
        let mut summary = Snapshots::default();
        for line in snapshots.lines() {
            let [name, used, created] = columns(line)?;
            summary.add(name, used.parse().ok(), created.parse().ok());
        }
        datasets
            .lines()
            .map(|line| {
                let [name, used, refer, quota, ratio, snapshots] = columns(line)?;
                let mut dataset = Dataset {
                    name: name.to_owned(),
                    used_bytes: used.parse().ok(),
                    referenced_bytes: refer.parse().ok(),
                    quota_bytes: quota.parse().ok().filter(|quota| *quota != 0),
                    compression_ratio: ratio.trim_end_matches('x').parse().ok(),
                    snapshot_used_bytes: snapshots.parse().ok(),
                    ..Dataset::default()
                };
                summary.apply(&mut dataset, now);
                Ok(dataset)
            })
            .collect()
    }

    pub async fn disks(&self) -> Result<Vec<Disk>> {
        let mut cached = self.cached_disks().await?;
        let Some(smartctl) = &self.smartctl else {
            ensure!(
                self.state_dir.is_some(),
                "smartctl and SMART state directory are unavailable"
            );
            return Ok(cached.into_values().collect());
        };
        let scan: Value = match smart(smartctl, &["--scan", "-j"]).await {
            Ok(scan) => scan,
            Err(_) if self.state_dir.is_some() => return Ok(cached.into_values().collect()),
            Err(error) => return Err(error),
        };
        let devices = scan["devices"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        ensure!(devices.len() <= 256, "too many local SMART devices");
        let devices: Vec<_> = devices
            .iter()
            .filter_map(|device| {
                let path = device["name"].as_str().filter(|name| device_path(name))?;
                let kind = device["type"].as_str().filter(|kind| {
                    !kind.is_empty()
                        && kind.len() <= 64
                        && kind
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b",_+-".contains(&c))
                });
                let label = device["info_name"]
                    .as_str()
                    .filter(|name| name.starts_with(path) && name.len() <= 128)
                    .unwrap_or(path);
                Some((path.to_owned(), kind.map(str::to_owned), label.to_owned()))
            })
            .collect();
        let seen = stream::iter(devices)
            .map(|(path, kind, label)| async move {
                let args = if let Some(kind) = kind.as_deref() {
                    vec!["-HjA", "-d", kind, &path]
                } else {
                    vec!["-HjA", &path]
                };
                let disk = match smart(smartctl, &args).await {
                    Ok(value) => Disk::from_smart(label, &value),
                    Err(_) => Disk {
                        disk: label,
                        notice: Some("SMART read failed; check host permissions"),
                        ..Disk::default()
                    },
                };
                (path, disk)
            })
            .buffered(8)
            .collect::<Vec<_>>()
            .await;
        let mut disks = Vec::new();
        let mut labels = BTreeSet::new();
        for (path, disk) in seen {
            if !labels.insert(disk.disk.clone()) {
                continue;
            }
            let fallback = cached.remove(&path);
            disks.push(if disk.notice.is_some() {
                fallback.unwrap_or(disk)
            } else {
                disk
            });
        }
        disks.extend(cached.into_values());
        Ok(disks)
    }

    async fn cached_disks(&self) -> Result<BTreeMap<String, Disk>> {
        let mut disks = BTreeMap::new();
        let Some(dir) = &self.state_dir else {
            return Ok(disks);
        };
        let mut entries = tokio::fs::read_dir(dir)
            .await
            .context("cannot open STORAGE_SMART_STATE_DIR")?;
        let mut count = 0;
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            if path.extension().is_none_or(|ext| ext != "json")
                || !entry.file_type().await?.is_file()
            {
                continue;
            }
            count += 1;
            ensure!(count <= 256, "too many SMART JSON state files");
            let stem = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .context("invalid SMART state filename")?;
            let name = format!("/dev/{stem}");
            ensure!(device_path(&name), "invalid SMART state filename");
            let mut file = tokio::fs::File::open(path).await?.take(1024 * 1024 + 1);
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).await?;
            ensure!(
                bytes.len() <= 1024 * 1024,
                "SMART state file exceeds size limit"
            );
            let value: Value =
                serde_json::from_slice(&bytes).context("invalid SMART state JSON")?;
            ensure!(
                smart_complete(&value),
                "SMART state file reports an incomplete probe"
            );
            disks.insert(name.clone(), Disk::from_smart(name, &value));
        }
        Ok(disks)
    }

    pub async fn write(
        &self,
        action: Action,
        target: &str,
        snapshot: Option<&str>,
    ) -> Result<Value> {
        match action {
            Action::Snapshot => {
                let zfs = self.zfs.as_ref().context("zfs is unavailable")?;
                let full_name = format!("{target}@{}", snapshot.context("missing snapshot name")?);
                command(zfs, &["snapshot", &full_name]).await?;
                Ok(json!({"snapshot": full_name}))
            }
            Action::StartScrub => {
                let zpool = self.zpool.as_ref().context("zpool is unavailable")?;
                command(zpool, &["scrub", target]).await?;
                Ok(json!({"scrub_requested": true}))
            }
        }
    }
}

async fn run(program: &Path, args: &[&str]) -> Result<(i32, Vec<u8>)> {
    let name = program
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("storage utility");
    timeout(Duration::from_secs(15), async {
        let mut child = Command::new(program)
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .env("TZ", "UTC")
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("cannot start {name}"))?;
        let mut output = Vec::new();
        child
            .stdout
            .take()
            .context("missing command output")?
            .take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut output)
            .await?;
        ensure!(
            output.len() <= MAX_BYTES,
            "{name} output exceeds size limit"
        );
        let status = child
            .wait()
            .await?
            .code()
            .with_context(|| format!("{name} terminated by signal"))?;
        Ok((status, output))
    })
    .await
    .with_context(|| format!("{name} timed out"))?
}

async fn command(program: &Path, args: &[&str]) -> Result<String> {
    let (status, bytes) = run(program, args).await?;
    ensure!(
        status == 0,
        "local {} {} failed (exit {status})",
        program.display(),
        args[0]
    );
    let output = String::from_utf8(bytes).context("invalid UTF-8 from local ZFS command")?;
    // Older OpenZFS prints these messages when the requested inventory is empty.
    if matches!(
        output.trim(),
        "no pools available" | "no datasets available"
    ) {
        return Ok(String::new());
    }
    Ok(output)
}

async fn smart(program: &Path, args: &[&str]) -> Result<Value> {
    let (status, bytes) = run(program, args).await?;
    // Bits 3–7 are health findings, not command failures. Bit 2 can describe
    // individual unsupported attributes; retain a report with actual observations.
    ensure!(
        status & 0b011 == 0,
        "smartctl could not read the device (exit {status})"
    );
    let value = serde_json::from_slice(&bytes).context("invalid smartctl JSON")?;
    ensure!(
        smart_complete(&value),
        "smartctl reports an incomplete probe"
    );
    Ok(value)
}

fn smart_complete(value: &Value) -> bool {
    value.is_object()
        && value["smartctl"]["exit_status"]
            .as_u64()
            .is_none_or(|status| status & 0b011 == 0)
}

fn device_path(name: &str) -> bool {
    name.len() <= 128
        && name.strip_prefix("/dev/").is_some_and(|rest| {
            rest.split('/').all(|part| {
                !part.is_empty()
                    && part != "."
                    && part != ".."
                    && part
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b".+_-".contains(&c))
            })
        })
}

fn columns<const N: usize>(line: &str) -> Result<[&str; N]> {
    let columns: Vec<_> = line.split('\t').collect();
    columns
        .try_into()
        .map_err(|_| anyhow::anyhow!("unexpected local ZFS columns"))
}

fn parse_status(status: &str) -> BTreeMap<String, Pool> {
    let mut pools = BTreeMap::new();
    let mut current = None;
    let mut in_config = false;
    let mut parents: Vec<(usize, &str)> = Vec::new();
    for line in status.lines() {
        let field = line.trim();
        if let Some(name) = field.strip_prefix("pool: ") {
            current = Some(name);
            in_config = false;
            parents.clear();
            pools.insert(
                name.to_owned(),
                Pool {
                    name: name.to_owned(),
                    ..Pool::default()
                },
            );
        }
        let Some(pool) = current.and_then(|name| pools.get_mut(name)) else {
            continue;
        };
        if let Some(state) = field.strip_prefix("state: ") {
            pool.state = state.to_owned();
        } else if let Some(scan) = field.strip_prefix("scan: scrub repaired ") {
            pool.last_scrub_repaired_bytes = scan.split_whitespace().next().and_then(parse_bytes);
            pool.last_scrub_at = scan.rsplit_once(" on ").and_then(|(_, date_str)| {
                let normalized = date_str
                    .split_whitespace()
                    .skip(1)
                    .collect::<Vec<_>>()
                    .join(" ");
                let datetime = PrimitiveDateTime::parse(
                    &normalized,
                    format_description!(
                        "[month repr:short] [day padding:none] [hour]:[minute]:[second] [year]"
                    ),
                )
                .ok()?;
                date(datetime.assume_utc().unix_timestamp().try_into().ok()?)
            });
        } else if field.starts_with("NAME ") {
            in_config = true;
        } else if field.starts_with("errors:") {
            in_config = false;
        } else if in_config && !field.is_empty() {
            let indent = line.len() - line.trim_start().len();
            let mut fields = field.split_whitespace();
            let Some(name) = fields.next() else { continue };
            while parents.last().is_some_and(|(depth, _)| *depth >= indent) {
                parents.pop();
            }
            parents.push((indent, name));
            let (Some(state), Some(read), Some(write), Some(cksum)) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            if name != pool.name {
                pool.vdevs.push(Vdev {
                    path: parents
                        .iter()
                        .skip(1)
                        .map(|(_, name)| *name)
                        .collect::<Vec<_>>()
                        .join("/"),
                    state: state.to_owned(),
                    read: read.parse().ok(),
                    write: write.parse().ok(),
                    cksum: cksum.parse().ok(),
                });
            }
        }
    }
    pools
}

fn parse_bytes(value: &str) -> Option<u64> {
    if let Ok(bytes) = value.parse() {
        return Some(bytes);
    }
    let (amount, unit) = value.split_at_checked(value.len().checked_sub(1)?)?;
    let power = "BKMGTPE".find(unit)?;
    let amount: f64 = amount.parse().ok()?;
    Some((amount * 1024_f64.powi(power as i32)) as u64)
}
