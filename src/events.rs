use std::collections::BTreeMap;

use feno_plugin_sdk::events::{
    CursorCodec, EventDescriptor, EventOccurrence, EventsPollPage, McpEventDeliveryMode,
    Sep3415Error, Sep3415EventSource, now_ms,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{
    Storage,
    model::{Disk, Pool},
};

const POOL: &str = "pool.degraded_or_errors";
const DISK: &str = "disk.smart_warning";
const NAS: &str = "replication_or_alert.failed";
const MAX_AGE_MS: u64 = 60 * 60 * 1000;

type Mark = [Option<u64>; 6];
type Watermark = BTreeMap<String, Mark>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TemperatureFilter {
    max_temp_c: Option<u8>,
}

struct Observation {
    key: String,
    state: Mark,
    data: Value,
    counters: &'static [&'static str],
    warnings: &'static [&'static str],
    report_existing_errors: bool,
}

impl Observation {
    fn change(&self, previous: Mark) -> Option<Value> {
        let mut reasons = Vec::new();
        let mut deltas = serde_json::Map::new();
        for (index, reason) in self.counters.iter().enumerate() {
            match (previous[index], self.state[index]) {
                (Some(before), Some(after)) if after > before => {
                    deltas.insert((*reason).to_owned(), json!(after - before));
                    reasons.push(*reason);
                }
                (None, Some(after)) if self.report_existing_errors && after > 0 => {
                    // An existing error is observable, but the increase is not.
                    reasons.push(*reason);
                }
                _ => {}
            }
        }
        for (index, reason) in self.warnings.iter().enumerate() {
            let index = self.counters.len() + index;
            if self.state[index].is_some_and(|value| value > 0)
                && self.state[index] != previous[index]
            {
                reasons.push(*reason);
            }
        }
        if reasons.is_empty() {
            return None;
        }
        let mut data = self.data.clone();
        data["reasons"] = json!(reasons);
        data["deltas"] = json!(deltas);
        Some(data)
    }

    fn advance(&self, previous: Mark) -> Mark {
        std::array::from_fn(|index| self.state[index].or(previous[index]))
    }
}

#[feno_plugin_sdk::async_trait]
impl Sep3415EventSource for Storage {
    fn emit_bootstrap_events(&self) -> bool {
        true
    }

    fn descriptors(&self) -> Vec<EventDescriptor> {
        let no_filters = json!({});
        [
            (POOL, "A pool is no longer ONLINE or vdev errors were detected.", no_filters.clone(),
                self.nas.is_some() || self.local.as_ref().is_some_and(|local| local.has_pools())),
            (DISK, "SMART health, sector delta, spare or temperature warning.",
                json!({"max_temp_c": {"type": "integer", "minimum": 1, "maximum": 125, "default": 55}}),
                self.nas.is_some() || self.local.as_ref().is_some_and(|local| local.has_disks())),
            (NAS, "A new TrueNAS warning, critical alert or failed replication.", no_filters, self.nas.is_some()),
        ].into_iter().filter(|(_, _, _, available)| *available).map(|(name, description, properties, _)| EventDescriptor {
            name: name.to_owned(), description: description.to_owned(),
            input_schema: json!({"type": "object", "properties": properties, "additionalProperties": false}),
            delivery: vec![McpEventDeliveryMode::Poll, McpEventDeliveryMode::Push],
        }).collect()
    }

    async fn poll_events(
        &self,
        name: &str,
        args: &Value,
        cursor: Option<&str>,
        max_age_ms: Option<u64>,
        limit: usize,
    ) -> Result<EventsPollPage, Sep3415Error> {
        if !self.descriptors().iter().any(|event| event.name == name) || !args.is_object() {
            return Err(Sep3415Error::invalid_params(
                "storage event unavailable or invalid filter",
            ));
        }
        let max_temp = if name == DISK {
            let filter: TemperatureFilter = serde_json::from_value(args.clone())
                .map_err(|_| Sep3415Error::invalid_params("invalid SMART temperature filter"))?;
            filter.max_temp_c.unwrap_or(55)
        } else if args.as_object().is_some_and(|args| args.is_empty()) {
            0
        } else {
            return Err(Sep3415Error::invalid_params("event has no filters"));
        };
        if name == DISK && !(1..=125).contains(&max_temp) {
            return Err(Sep3415Error::invalid_params("max_temp_c must be 1–125"));
        }
        let codec = self.cursors.scoped(format!("{name}/{max_temp}"));
        let previous = cursor.map(|cursor| codec.decode(cursor)).transpose()?;
        let observations = self.observe(name, max_temp).await?;
        let now = now_ms();
        let mut page = EventsPollPage {
            next_poll_ms: Some(15_000),
            ..EventsPollPage::default()
        };
        let mut marks = Watermark::new();
        if let Some(previous) = &previous {
            if previous.ts_ms > now {
                return Err(Sep3415Error::InvalidCursor);
            }
            page.truncated = now.saturating_sub(previous.ts_ms)
                > max_age_ms.unwrap_or(MAX_AGE_MS).min(MAX_AGE_MS);
            if !page.truncated {
                marks = serde_json::from_str(&previous.last_id)
                    .map_err(|_| Sep3415Error::InvalidCursor)?;
            }
        }
        let baseline = page.truncated || (previous.is_none() && name == NAS);
        marks.retain(|key, _| observations.contains_key(key));
        let mut pending = Vec::new();
        for observation in observations.into_values() {
            let mut before = marks.get(&observation.key).copied().unwrap_or_default();
            if let (Some(prior), Some(current)) = (before[5], observation.state[5])
                && prior != current
            {
                before = Mark::default();
            }
            let after = observation.advance(before);
            if !baseline && let Some(data) = observation.change(before) {
                pending.push((observation.key, after, data));
            } else if after.iter().any(Option::is_some) {
                marks.insert(observation.key, after);
            }
        }
        let limit = limit.clamp(1, 100);
        page.has_more = pending.len() > limit;
        let timestamp_error = |_| Sep3415Error::upstream("invalid observation timestamp");
        let event_time = OffsetDateTime::from_unix_timestamp_nanos(i128::from(now) * 1_000_000)
            .map_err(timestamp_error)?
            .format(&Rfc3339)
            .map_err(|_| Sep3415Error::upstream("invalid observation timestamp"))?;
        for (key, after, data) in pending.into_iter().take(limit) {
            let identity = json!([
                name,
                key,
                previous.as_ref().map(|cursor| cursor.ts_ms),
                marks.get(&key),
                after
            ]);
            let event_id = digest(&identity.to_string(), 32);
            marks.insert(key, after);
            page.events.push(EventOccurrence {
                event_id,
                name: name.to_owned(),
                data,
                cursor: Some(encode(&codec, now, &marks)?),
                timestamp: event_time.clone(),
            });
        }
        page.cursor = Some(encode(&codec, now, &marks)?);
        Ok(page)
    }
}

fn encode(codec: &CursorCodec, now: u64, marks: &Watermark) -> Result<String, Sep3415Error> {
    let watermark = serde_json::to_string(marks)
        .map_err(|_| Sep3415Error::upstream("cannot encode storage watermark"))?;
    codec
        .encode(now, &watermark)
        .map_err(|_| Sep3415Error::upstream("storage inventory exceeds cursor capacity"))
}

impl Storage {
    async fn observe(
        &self,
        name: &str,
        max_temp: u8,
    ) -> Result<BTreeMap<String, Observation>, Sep3415Error> {
        let mut observations = BTreeMap::new();
        let mut add = |observation: Observation| {
            observations.insert(observation.key.clone(), observation);
        };
        match name {
            POOL => {
                let (local, nas) = tokio::try_join!(
                    async {
                        if let Some(local) = self.local.as_ref().filter(|local| local.has_pools()) {
                            local.pools().await
                        } else {
                            Ok(Vec::new())
                        }
                    },
                    async {
                        if let Some(nas) = &self.nas {
                            nas.pools().await
                        } else {
                            Ok(Vec::new())
                        }
                    },
                )?;
                for (source, pools) in [("local", local), ("truenas", nas)] {
                    for pool in pools {
                        pool_observations(&mut add, source, pool);
                    }
                }
            }
            DISK => {
                let (local, nas) = tokio::try_join!(
                    async {
                        if let Some(local) = self.local.as_ref().filter(|local| local.has_disks()) {
                            local.disks().await
                        } else {
                            Ok(Vec::new())
                        }
                    },
                    async {
                        if let Some(nas) = &self.nas {
                            nas.disks().await
                        } else {
                            Ok(Vec::new())
                        }
                    },
                )?;
                for (source, disks) in [("local", local), ("truenas", nas)] {
                    for disk in disks {
                        add(disk_observation(source, disk, max_temp));
                    }
                }
            }
            NAS => {
                let nas = self
                    .nas
                    .as_ref()
                    .ok_or_else(|| Sep3415Error::invalid_params("TrueNAS backend unavailable"))?;
                let (alerts, replications) = tokio::try_join!(nas.alerts(), nas.replications())?;
                for mut alert in alerts {
                    if !matches!(
                        alert["level"].as_str(),
                        Some("WARNING" | "ERROR" | "CRITICAL" | "ALERT" | "EMERGENCY")
                    ) {
                        continue;
                    }
                    let key = json!([
                        "alert",
                        alert["id"].as_str().map_or_else(
                            || json!([alert["class"], alert["message"], alert["created_at"]]),
                            |id| json!(id)
                        )
                    ]);
                    alert["backend"] = json!("truenas");
                    alert["kind"] = json!("alert");
                    add(Observation {
                        key: digest(&key.to_string(), 16),
                        state: [Some(1), None, None, None, None, None],
                        data: alert,
                        counters: &[],
                        warnings: &["new_alert"],
                        report_existing_errors: false,
                    });
                }
                for mut task in replications {
                    let key = digest(
                        &json!(["replication", task["id"], task["name"]]).to_string(),
                        16,
                    );
                    let failed =
                        matches!(task["state"].as_str(), Some("ERROR" | "FAILED" | "ABORTED"));
                    let run = if failed {
                        let run = json!([task["job_id"], task["updated_at"]]);
                        stamp(&run.to_string())
                    } else {
                        0
                    };
                    task["backend"] = json!("truenas");
                    task["kind"] = json!("replication");
                    add(Observation {
                        key,
                        state: [Some(run), None, None, None, None, None],
                        data: task,
                        counters: &[],
                        warnings: &["replication_failed"],
                        report_existing_errors: false,
                    });
                }
            }
            _ => return Err(Sep3415Error::invalid_params("unknown storage event")),
        }
        Ok(observations)
    }
}

fn pool_observations(add: &mut impl FnMut(Observation), backend: &str, pool: Pool) {
    add(Observation {
        key: digest(&json!([backend, &pool.name]).to_string(), 16),
        state: [
            if pool.state.is_empty() {
                None
            } else {
                Some(u64::from(pool.state != "ONLINE"))
            },
            None,
            None,
            None,
            None,
            None,
        ],
        data: json!({"backend": backend, "pool": pool.name, "state": pool.state}),
        counters: &[],
        warnings: &["pool_not_online"],
        report_existing_errors: false,
    });
    for vdev in pool.vdevs {
        add(Observation {
            key: digest(&json!([backend, pool.name, vdev.path]).to_string(), 16),
            state: [vdev.read, vdev.write, vdev.cksum, None, None, None],
            data: json!({"backend": backend, "pool": pool.name, "vdev": vdev.path,
                "state": vdev.state, "read": vdev.read, "write": vdev.write, "cksum": vdev.cksum}),
            counters: &["read", "write", "cksum"],
            warnings: &[],
            report_existing_errors: true,
        });
    }
}

fn disk_observation(backend: &str, disk: Disk, max_temp: u8) -> Observation {
    let key = digest(&json!([backend, disk.disk]).to_string(), 16);
    let state = [
        disk.reallocated_sectors,
        disk.pending_sectors,
        disk.passed.map(|value| u64::from(!value)),
        disk.low_spare().map(u64::from),
        disk.temperature_c
            .map(|temp| u64::from(temp >= f64::from(max_temp))),
        disk.serial
            .as_deref()
            .filter(|serial| !serial.is_empty())
            .map(stamp),
    ];
    let data = json!({
        "backend": backend, "disk": disk.disk, "model": disk.model, "serial": disk.serial,
        "temperature_c": disk.temperature_c, "max_temp_c": max_temp, "passed": disk.passed,
        "reallocated_sectors": disk.reallocated_sectors, "pending_sectors": disk.pending_sectors,
        "nvme_spare": disk.nvme_spare, "nvme_spare_threshold": disk.nvme_spare_threshold,
    });
    Observation {
        key,
        state,
        data,
        counters: &["reallocated_sectors", "pending_sectors"],
        warnings: &[
            "smart_failed",
            "nvme_spare_below_threshold",
            "high_temperature",
        ],
        report_existing_errors: false,
    }
}

fn digest(value: &str, bytes: usize) -> String {
    hex::encode(&Sha256::digest(value.as_bytes())[..bytes])
}

fn stamp(value: &str) -> u64 {
    let bytes = Sha256::digest(value);
    u64::from_be_bytes(bytes[..8].try_into().expect("8-byte slice")).max(1)
}
