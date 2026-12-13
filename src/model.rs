use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub(crate) fn text(value: &Value) -> Option<String> {
    let value = value.as_str()?;
    let value = feno_plugin_sdk::redact_secrets(value);
    Some(value[..value.floor_char_boundary(512)].to_owned())
}

pub(crate) fn number(value: &Value) -> Option<u64> {
    let value = property(value);
    value.as_u64().or_else(|| value.as_str()?.parse().ok())
}

pub(crate) fn decimal(value: &Value) -> Option<f64> {
    let value = property(value);
    value.as_f64().or_else(|| {
        let parsed: f64 = value.as_str()?.trim_end_matches(['%', 'x']).parse().ok()?;
        parsed.is_finite().then_some(parsed)
    })
}

pub(crate) fn property(value: &Value) -> &Value {
    value
        .get("parsed")
        .or_else(|| value.get("rawvalue"))
        .or_else(|| value.get("value"))
        .unwrap_or(value)
}

pub(crate) fn date(seconds: u64) -> Option<String> {
    OffsetDateTime::from_unix_timestamp(seconds.try_into().ok()?)
        .ok()?
        .format(&Rfc3339)
        .ok()
}

pub(crate) fn timestamp(value: &Value) -> Option<u64> {
    let value = property(value);
    number(value)
        .or_else(|| number(&value["$date"]).map(|ms| ms / 1000))
        .or_else(|| {
            OffsetDateTime::parse(value.as_str()?, &Rfc3339)
                .ok()?
                .unix_timestamp()
                .try_into()
                .ok()
        })
}

#[derive(Default, Serialize)]
pub(crate) struct Pool {
    pub name: String,
    pub state: String,
    pub capacity_pct: Option<f64>,
    pub fragmentation_pct: Option<f64>,
    pub size_bytes: Option<u64>,
    pub allocated_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub last_scrub_at: Option<String>,
    pub last_scrub_repaired_bytes: Option<u64>,
    pub vdevs: Vec<Vdev>,
}

#[derive(Serialize)]
pub(crate) struct Vdev {
    pub path: String,
    pub state: String,
    pub read: Option<u64>,
    pub write: Option<u64>,
    pub cksum: Option<u64>,
}

#[derive(Default, Serialize)]
pub(crate) struct Disk {
    pub disk: String,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub temperature_c: Option<f64>,
    pub power_on_hours: Option<u64>,
    pub passed: Option<bool>,
    pub reallocated_sectors: Option<u64>,
    pub pending_sectors: Option<u64>,
    pub uncorrectable_errors: Option<u64>,
    pub nvme_percentage_used: Option<u64>,
    pub nvme_media_errors: Option<u64>,
    pub nvme_spare: Option<u64>,
    pub nvme_spare_threshold: Option<u64>,
    pub crc_udma_errors: Option<u64>,
    pub notice: Option<&'static str>,
}

impl Disk {
    pub fn from_smart(disk: String, value: &Value) -> Self {
        let ata = value
            .as_array()
            .or_else(|| value["ata_smart_attributes"]["table"].as_array());
        let attr = |id| {
            ata?.iter()
                .find(|row| row["id"].as_u64() == Some(id))
                .and_then(|row| number(&row["raw"]["value"]))
        };
        let nvme = &value["nvme_smart_health_information_log"];
        Self {
            disk,
            model: text(&value["model_name"])
                .or_else(|| text(&value["scsi_model_name"]))
                .or_else(|| text(&value["product"])),
            serial: text(&value["serial_number"]),
            temperature_c: decimal(&value["temperature"]["current"])
                .or_else(|| decimal(&nvme["temperature"]))
                .or_else(|| attr(194).map(|raw| (raw & 255) as f64)),
            power_on_hours: number(&value["power_on_time"]["hours"])
                .or_else(|| number(&nvme["power_on_hours"]))
                .or_else(|| attr(9)),
            passed: value["smart_status"]["passed"].as_bool(),
            reallocated_sectors: attr(5).or_else(|| number(&value["scsi_grown_defect_list"])),
            pending_sectors: attr(197),
            uncorrectable_errors: attr(198).or_else(|| {
                let log = value["scsi_error_counter_log"].as_object()?;
                log.values()
                    .filter_map(|row| number(&row["total_uncorrected_errors"]))
                    .reduce(u64::saturating_add)
            }),
            nvme_percentage_used: number(&nvme["percentage_used"]),
            nvme_media_errors: number(&nvme["media_errors"]),
            nvme_spare: number(&nvme["available_spare"]),
            nvme_spare_threshold: number(&nvme["available_spare_threshold"])
                .or_else(|| number(&nvme["spare_thresh"])),
            crc_udma_errors: attr(199),
            notice: None,
        }
    }

    pub fn matches(&self, filter: Option<&str>) -> bool {
        filter.is_none_or(|filter| {
            [
                &self.disk,
                self.model.as_deref().unwrap_or_default(),
                self.serial.as_deref().unwrap_or_default(),
            ]
            .iter()
            .any(|field| field.to_ascii_lowercase().contains(filter))
        })
    }

    pub fn low_spare(&self) -> Option<bool> {
        Some(self.nvme_spare? < self.nvme_spare_threshold?)
    }

    pub fn has_problem(&self) -> bool {
        self.passed == Some(false)
            || self.low_spare() == Some(true)
            || self.temperature_c.is_some_and(|temp| temp >= 55.0)
            || self.nvme_percentage_used.is_some_and(|used| used >= 100)
            || [
                self.reallocated_sectors,
                self.pending_sectors,
                self.uncorrectable_errors,
                self.nvme_media_errors,
                self.crc_udma_errors,
            ]
            .into_iter()
            .flatten()
            .any(|count| count > 0)
    }
}

#[derive(Default, Serialize)]
pub(crate) struct Dataset {
    pub name: String,
    pub used_bytes: Option<u64>,
    pub referenced_bytes: Option<u64>,
    pub quota_bytes: Option<u64>,
    pub quota_pct: Option<f64>,
    pub compression_ratio: Option<f64>,
    pub snapshot_used_bytes: Option<u64>,
    pub latest_snapshot: Option<String>,
    pub latest_snapshot_age_seconds: Option<u64>,
}

#[derive(Default)]
pub(crate) struct Snapshots(BTreeMap<String, SnapshotSummary>);

#[derive(Default)]
struct SnapshotSummary {
    used: u64,
    incomplete_usage: bool,
    latest: Option<(u64, String)>,
}

impl Snapshots {
    pub fn add(&mut self, snapshot: &str, bytes: Option<u64>, created: Option<u64>) {
        if let Some((dataset, _)) = snapshot.split_once('@') {
            let summary = self.0.entry(dataset.to_owned()).or_default();
            if let Some(bytes) = bytes {
                summary.used = summary.used.saturating_add(bytes);
            } else {
                summary.incomplete_usage = true;
            }
            if let Some(created) = created.filter(|created| {
                summary
                    .latest
                    .as_ref()
                    .is_none_or(|(old, _)| created >= old)
            }) {
                summary.latest = Some((created, snapshot.to_owned()));
            }
        }
    }

    pub fn apply(&self, dataset: &mut Dataset, now: u64) {
        let info = self.0.get(&dataset.name);
        if dataset.snapshot_used_bytes.is_none() {
            dataset.snapshot_used_bytes = info.map_or(Some(0), |summary| {
                (!summary.incomplete_usage).then_some(summary.used)
            });
        }
        if let Some((created, name)) = info.and_then(|summary| summary.latest.as_ref()) {
            dataset.latest_snapshot = Some(name.clone());
            dataset.latest_snapshot_age_seconds = Some(now.saturating_sub(*created));
        }
        dataset.quota_pct = percent(dataset.used_bytes, dataset.quota_bytes);
    }
}

pub(crate) fn percent(part: Option<u64>, total: Option<u64>) -> Option<f64> {
    Some(part? as f64 * 100.0 / total.filter(|total| *total > 0)? as f64)
}
