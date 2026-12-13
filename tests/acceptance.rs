use std::{
    fs,
    os::unix::fs::PermissionsExt,
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use rcgen::generate_simple_self_signed;
use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines},
    net::TcpListener,
    process::{Child, ChildStdin, ChildStdout, Command},
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::{
        Message,
        handshake::server::{Request, Response},
    },
};

struct StdioMcp {
    _child: Child,
    input: ChildStdin,
    output: Lines<BufReader<ChildStdout>>,
    id: u64,
}

impl StdioMcp {
    async fn start(env: &[(&str, &str)]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_feno-mcp-storage"))
            .env_clear()
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut mcp = Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()).lines(),
            _child: child,
            id: 0,
        };
        let initialized = mcp
            .request(
                "initialize",
                json!({
                    "protocolVersion": "2026-07-28", "capabilities": {},
                    "clientInfo": {"name": "storage fixture", "version": "0.1"}
                }),
            )
            .await;
        assert!(
            initialized["result"]["serverInfo"].is_object(),
            "{initialized}"
        );
        mcp.send(json!({"jsonrpc":"2.0", "method":"notifications/initialized"}))
            .await;
        mcp
    }

    async fn send(&mut self, message: Value) {
        self.input
            .write_all(format!("{message}\n").as_bytes())
            .await
            .unwrap();
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        self.send(json!({"jsonrpc":"2.0","id": self.id, "method": method, "params": params}))
            .await;
        let reply = self.receive().await;
        assert_eq!(reply["id"], self.id, "{reply}");
        reply
    }

    async fn receive(&mut self) -> Value {
        let line = timeout(Duration::from_secs(10), self.output.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        serde_json::from_str(&line).unwrap()
    }

    async fn call(&mut self, name: &str, arguments: Value) -> Value {
        let reply = self
            .request("tools/call", json!({"name": name, "arguments": arguments}))
            .await;
        assert_ne!(reply["result"]["isError"], true, "{reply}");
        reply["result"]["structuredContent"].clone()
    }

    async fn poll(&mut self, name: &str, args: Value, cursor: Option<&Value>, limit: u64) -> Value {
        let mut params = json!({"name": name, "arguments": args, "limit": limit});
        if let Some(cursor) = cursor {
            params["cursor"] = cursor.clone();
        }
        self.request("events/poll", params).await
    }
}

fn smart(sectors: u64, health: bool, temp: u64, spare: u64) -> Value {
    json!({
        "serial_number": "SDA-0001", "model_name": "Synthetic Drive",
        "temperature": {"current": temp}, "power_on_time": {"hours": 100},
        "smart_status": {"passed": health},
        "ata_smart_attributes": {"table": [
            {"id": 5, "raw": {"value": sectors}}, {"id": 197, "raw": {"value": 0}},
            {"id": 198, "raw": {"value": 0}}, {"id": 199, "raw": {"value": 1}}
        ]},
        "nvme_smart_health_information_log": {
            "percentage_used": 6, "media_errors": 0, "available_spare": spare,
            "available_spare_threshold": 10
        }
    })
}

fn shell_fixture(dir: &TempDir, name: &str, script: &str) {
    let path = dir.path().join(name);
    fs::write(&path, format!("#!/bin/sh\nset -eu\n{script}")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[tokio::test]
async fn storage_smart_delta_and_schema_safety_test() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("smart-record");
    // A synthetic executable supplies smartctl JSON. No device is opened.
    shell_fixture(
        &dir,
        "smartctl",
        &format!(
            r#"
if [ "$*" = "--scan -j" ]; then
    printf '%s\n' '{{"devices":[{{"name":"/dev/sda","type":"sat"}}]}}'
elif [ "$*" = "-HjA -d sat /dev/sda" ]; then
    /bin/cat '{}'
    exit 8
else
    exit 1
fi
"#,
            state.display()
        ),
    );
    fs::write(&state, smart(0, true, 41, 100).to_string()).unwrap();
    let mut mcp = StdioMcp::start(&[
        ("STORAGE_BACKEND", "local"),
        ("PATH", dir.path().to_str().unwrap()),
    ])
    .await;
    let schemas = mcp.request("tools/list", json!({})).await;
    let tools = schemas["result"]["tools"].as_array().unwrap();
    assert_eq!(tools, &feno_mcp_storage::tools());
    feno_plugin_sdk::testing::assert_tools_token_budget(tools, 820);
    let names: Vec<_> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "list_pools_and_vdevs",
            "check_disks_smart",
            "list_datasets_and_snapshots",
            "list_nas_alerts_and_shares",
            "create_zfs_snapshot_or_scrub",
        ]
    );
    assert!(
        tools
            .iter()
            .all(|tool| tool["annotations"]["destructiveHint"] == false)
    );
    assert_eq!(
        tools[4]["inputSchema"]["properties"]["action"]["enum"],
        json!(["snapshot", "start_scrub"])
    );
    assert_eq!(tools[4]["annotations"]["readOnlyHint"], false);

    let name = "disk.smart_warning";
    let baseline = mcp.poll(name, json!({}), None, 1).await;
    assert_eq!(baseline["result"]["events"], json!([]), "{baseline}");
    let cursor = &baseline["result"]["cursor"];
    assert!(cursor.is_string());
    fs::write(&state, smart(2, true, 41, 100).to_string()).unwrap();
    let delta = mcp.poll(name, json!({}), Some(cursor), 1).await;
    let changed = &delta["result"]["events"][0];
    assert_eq!(changed["name"], name, "{delta}");
    assert_eq!(changed["data"]["backend"], "local");
    assert_eq!(changed["data"]["disk"], "/dev/sda");
    assert_eq!(changed["data"]["model"], "Synthetic Drive");
    assert_eq!(changed["data"]["serial"], "SDA-0001");
    assert_eq!(changed["data"]["reallocated_sectors"], 2);
    assert_eq!(changed["data"]["deltas"], json!({"reallocated_sectors": 2}));
    let replay = mcp
        .poll(name, json!({"max_temp_c": 55}), Some(cursor), 1)
        .await;
    assert_eq!(replay["result"]["events"][0]["eventId"], changed["eventId"]);
    let mismatched = mcp
        .poll(name, json!({"max_temp_c": 54}), Some(cursor), 1)
        .await;
    assert_eq!(mismatched["error"]["code"], -32023);

    let fresh = mcp
        .poll(name, json!({}), Some(&delta["result"]["cursor"]), 1)
        .await;
    assert_eq!(fresh["result"]["events"], json!([]));
    fs::write(&state, smart(0, false, 55, 9).to_string()).unwrap();
    let failures = mcp
        .poll(name, json!({}), Some(&fresh["result"]["cursor"]), 1)
        .await;
    assert_eq!(failures["result"]["events"][0]["data"]["deltas"], json!({}));
    assert_eq!(
        failures["result"]["events"][0]["data"]["reasons"],
        json!([
            "smart_failed",
            "nvme_spare_below_threshold",
            "high_temperature"
        ])
    );
    let disks = mcp
        .call(
            "check_disks_smart",
            json!({"disk_filter":"synthetic", "problems_only":true}),
        )
        .await;
    assert_eq!(disks["local"][0]["crc_udma_errors"], 1);
    assert_eq!(disks["local"][0]["nvme_percentage_used"], 6);
    assert_eq!(disks["local"][0]["power_on_hours"], 100);
}

#[tokio::test]
async fn initial_smart_warnings_are_delivered_over_poll_and_push() {
    let dir = tempfile::tempdir().unwrap();
    let ata_path = dir.path().join("ata");
    let nvme_path = dir.path().join("nvme");
    shell_fixture(
        &dir,
        "smartctl",
        &format!(
            r#"
case "$*" in
    "--scan -j")
        printf '%s\n' '{{"devices":[{{"name":"/dev/sda","type":"sat"}},{{"name":"/dev/nvme0","type":"nvme"}}]}}' ;;
    "-HjA -d sat /dev/sda")
        /bin/cat '{}'
        exit 8 ;;
    "-HjA -d nvme /dev/nvme0")
        /bin/cat '{}' ;;
    *) exit 1 ;;
esac
"#,
            ata_path.display(),
            nvme_path.display(),
        ),
    );
    let ata = |sectors| {
        json!({
            "smartctl": {"exit_status": 8}, "serial_number": "ATA-1", "model_name": "Mock NAS HDD",
            "smart_status": {"passed": false}, "temperature": {"current": 33},
            "ata_smart_attributes": {"table":[
                {"id": 5, "name": "Reallocated_Sector_Ct", "raw": {"value": sectors}}
            ]}
        })
    };
    let nvme = json!({
        "smartctl": {"exit_status": 0}, "serial_number": "NVME-1", "model_name": "Mock NVMe",
        "smart_status": {"passed": true},
        "nvme_smart_health_information_log": {
            "temperature": 52, "available_spare": 100, "available_spare_threshold": 10
        }
    });
    fs::write(&ata_path, ata(8).to_string()).unwrap();
    fs::write(&nvme_path, nvme.to_string()).unwrap();
    let env = [
        ("STORAGE_BACKEND", "local"),
        ("PATH", dir.path().to_str().unwrap()),
    ];
    let mut mcp = StdioMcp::start(&env).await;
    let name = "disk.smart_warning";
    let filter = json!({"max_temp_c": 52});
    let initial = mcp.poll(name, filter.clone(), None, 10).await;
    let events = initial["result"]["events"].as_array().unwrap();
    assert_eq!(events.len(), 2, "{initial}");
    assert!(
        events
            .iter()
            .all(|event| event["data"]["deltas"] == json!({}))
    );
    assert!(events.iter().any(|event| {
        let data = &event["data"];
        data["serial"] == "ATA-1"
            && data["passed"] == false
            && data["reallocated_sectors"] == 8
            && data["reasons"] == json!(["smart_failed"])
    }));
    assert!(events.iter().any(|event| {
        let data = &event["data"];
        data["serial"] == "NVME-1"
            && data["temperature_c"] == 52.0
            && data["reasons"] == json!(["high_temperature"])
    }));

    let mut stream = StdioMcp::start(&env).await;
    let subscribed = stream
        .request("events/stream", json!({"name": name, "arguments": filter}))
        .await;
    let subscription_id = &subscribed["result"]["subscriptionId"];
    assert!(subscription_id.is_string(), "{subscribed}");
    for event in events {
        let notification = stream.receive().await;
        assert_eq!(
            notification["method"], "notifications/events/event",
            "{notification}"
        );
        assert_eq!(&notification["params"]["subscriptionId"], subscription_id);
        assert_eq!(notification["params"]["occurrence"]["data"], event["data"]);
    }
    let active = stream.receive().await;
    assert_eq!(active["method"], "notifications/events/active");
    assert!(active["params"]["cursor"].is_string());

    let unchanged = mcp
        .poll(name, filter.clone(), Some(&initial["result"]["cursor"]), 10)
        .await;
    assert_eq!(unchanged["result"]["events"], json!([]), "{unchanged}");
    fs::write(&ata_path, ata(10).to_string()).unwrap();
    let delta = mcp
        .poll(name, filter, Some(&unchanged["result"]["cursor"]), 10)
        .await;
    let events = delta["result"]["events"].as_array().unwrap();
    assert_eq!(events.len(), 1, "{delta}");
    assert_eq!(events[0]["data"]["serial"], "ATA-1");
    assert_eq!(events[0]["data"]["reasons"], json!(["reallocated_sectors"]));
    assert_eq!(
        events[0]["data"]["deltas"],
        json!({"reallocated_sectors": 2})
    );
}

#[tokio::test]
async fn local_pools_datasets_and_write_gate() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("writes");
    let status = dir.path().join("status");
    let online = "  pool: tank\n state: ONLINE\n  scan: scrub repaired 8192 in 00:00:42 with 0 errors on Sun Dec 13 01:02:03 2026\nconfig:\n\n        NAME       STATE    READ WRITE CKSUM\n        tank       ONLINE      0     0     0\n          mirror-0 ONLINE      0     0     0\n            sda    ONLINE      0     0     0\n\nerrors: No known data errors\n";
    fs::write(&status, online).unwrap();
    shell_fixture(
        &dir,
        "zpool",
        &format!(
            r#"
case "$*" in
    "status -p") /bin/cat '{}' ;;
    "list -Hp -o name,size,allocated,free,frag,cap,health")
        printf 'tank\t400\t100\t300\t7\t25\tONLINE\n' ;;
    "scrub tank") printf '%s\n' "zpool $*" >> '{}' ;;
    *) exit 1 ;;
esac
"#,
            status.display(),
            log.display()
        ),
    );
    shell_fixture(
        &dir,
        "zfs",
        &format!(
            r#"
case "$*" in
    "list -Hp -t filesystem,volume -o name,used,refer,quota,compressratio,usedbysnapshots")
        printf 'tank/a\t100\t40\t200\t1.25x\t14\ntank/b\t90\t80\t100\t1.00x\t0\n' ;;
    "list -Hp -t snapshot -o name,used,creation")
        printf 'tank/a@old\t7\t1700000000\ntank/a@new\t7\t1700000010\n' ;;
    "snapshot tank/a@feno-test") printf '%s\n' "zfs $*" >> '{}' ;;
    *) exit 1 ;;
esac
"#,
            log.display()
        ),
    );
    let env = [
        ("STORAGE_BACKEND", "local"),
        ("PATH", dir.path().to_str().unwrap()),
    ];
    let mut mcp = StdioMcp::start(&env).await;
    let denied = mcp
        .request(
            "tools/call",
            json!({"name":"create_zfs_snapshot_or_scrub",
        "arguments":{"action":"start_scrub","target":"tank"}}),
        )
        .await;
    assert_eq!(denied["result"]["isError"], true, "{denied}");
    assert!(denied.to_string().contains("PERMISSION_DENIED"));
    assert!(!log.exists());
    let pools = mcp.call("list_pools_and_vdevs", json!({})).await;
    assert_eq!(pools["local"][0]["last_scrub_at"], "2026-12-13T01:02:03Z");
    assert_eq!(pools["local"][0]["last_scrub_repaired_bytes"], 8192);
    assert_eq!(pools["local"][0]["fragmentation_pct"], 7.0);
    assert_eq!(pools["local"][0]["capacity_pct"], 25.0);
    assert_eq!(pools["local"][0]["vdevs"][1]["path"], "mirror-0/sda");

    let name = "pool.degraded_or_errors";
    let base = mcp.poll(name, json!({}), None, 1).await;
    let degraded = online
        .replace("state: ONLINE", "state: DEGRADED")
        .replace("tank       ONLINE", "tank       DEGRADED")
        .replace("mirror-0 ONLINE", "mirror-0 DEGRADED")
        .replace(
            "sda    ONLINE      0     0     0",
            "sda    DEGRADED    1     0     2  too many errors",
        );
    fs::write(&status, &degraded).unwrap();
    let first = mcp
        .poll(name, json!({}), Some(&base["result"]["cursor"]), 1)
        .await;
    assert_eq!(first["result"]["hasMore"], true, "{first}");
    let second = mcp
        .poll(name, json!({}), Some(&first["result"]["cursor"]), 1)
        .await;
    assert_eq!(second["result"]["hasMore"], false, "{second}");
    let events = [
        &first["result"]["events"][0]["data"],
        &second["result"]["events"][0]["data"],
    ];
    assert!(
        events
            .iter()
            .any(|event| event["reasons"] == json!(["pool_not_online"]))
    );
    assert!(
        events
            .iter()
            .any(|event| event["deltas"] == json!({"read": 1, "cksum": 2}))
    );

    // A new subscriber sees both existing conditions, paginated without invented deltas.
    let initial = mcp.poll(name, json!({}), None, 1).await;
    assert_eq!(initial["result"]["hasMore"], true, "{initial}");
    let continuation = mcp
        .poll(name, json!({}), Some(&initial["result"]["cursor"]), 1)
        .await;
    assert_eq!(continuation["result"]["hasMore"], false, "{continuation}");
    let events = [
        &initial["result"]["events"][0]["data"],
        &continuation["result"]["events"][0]["data"],
    ];
    assert!(events.iter().all(|event| event["deltas"] == json!({})));
    assert!(events.iter().any(|event| {
        event["state"] == "DEGRADED" && event["reasons"] == json!(["pool_not_online"])
    }));
    assert!(events.iter().any(|event| {
        event["vdev"] == "mirror-0/sda"
            && event["reasons"] == json!(["read", "cksum"])
            && event["read"] == 1
            && event["cksum"] == 2
    }));
    let unchanged = mcp
        .poll(name, json!({}), Some(&continuation["result"]["cursor"]), 10)
        .await;
    assert_eq!(unchanged["result"]["events"], json!([]), "{unchanged}");

    // A counter reset is not an increase; a later error is measured from the reset.
    fs::write(&status, degraded.replace("1     0     2", "0     0     0")).unwrap();
    let reset = mcp
        .poll(name, json!({}), Some(&unchanged["result"]["cursor"]), 10)
        .await;
    assert_eq!(reset["result"]["events"], json!([]), "{reset}");
    fs::write(&status, degraded.replace("1     0     2", "0     0     1")).unwrap();
    let increased = mcp
        .poll(name, json!({}), Some(&reset["result"]["cursor"]), 10)
        .await;
    assert_eq!(
        increased["result"]["events"][0]["data"]["deltas"],
        json!({"cksum": 1})
    );

    let datasets = mcp
        .call(
            "list_datasets_and_snapshots",
            json!({"pool":"tank","sort_by":"quota_pct"}),
        )
        .await;
    assert_eq!(datasets["local"][0]["name"], "tank/b");
    assert_eq!(datasets["local"][0]["quota_pct"], 90.0);
    assert_eq!(datasets["local"][1]["latest_snapshot"], "tank/a@new");
    assert_eq!(datasets["local"][1]["snapshot_used_bytes"], 14);

    let mut writable = StdioMcp::start(&[env[0], env[1], ("STORAGE_ALLOW_WRITES", "true")]).await;
    for args in [
        json!({"action":"snapshot","target":"tank/a@existing"}),
        json!({"action":"snapshot","target":"tank/a","snap_suffix":"a/b"}),
        json!({"action":"start_scrub","target":"-s"}),
        json!({"action":"start_scrub","target":"tank/a"}),
        json!({"action":"start_scrub","target":"tank","snap_suffix":"ignored"}),
    ] {
        let response = writable
            .request(
                "tools/call",
                json!({"name":"create_zfs_snapshot_or_scrub","arguments":args}),
            )
            .await;
        assert_eq!(response["result"]["isError"], true, "{response}");
    }
    assert!(!log.exists());
    let snapshot = writable
        .call(
            "create_zfs_snapshot_or_scrub",
            json!({"action":"snapshot","target":"local:tank/a","snap_suffix":"test"}),
        )
        .await;
    assert_eq!(snapshot["result"]["snapshot"], "tank/a@feno-test");
    writable
        .call(
            "create_zfs_snapshot_or_scrub",
            json!({"action":"start_scrub","target":"tank"}),
        )
        .await;
    assert_eq!(
        fs::read_to_string(log).unwrap(),
        "zfs snapshot tank/a@feno-test\nzpool scrub tank\n"
    );
}

struct TlsMock {
    url: String,
    pin: String,
    pem: String,
    requests: Arc<Mutex<Vec<(String, Value)>>>,
    task: JoinHandle<()>,
}

impl Drop for TlsMock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TlsMock {
    #[allow(
        deprecated,
        reason = "synthetic fixture uses the same TLS provider as the plugin"
    )]
    async fn start(
        rpc: bool,
        handler: impl Fn(&str, &Value) -> (u16, Value) + Send + Sync + 'static,
    ) -> Self {
        let cert = generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let pin = hex::encode(Sha256::digest(cert.cert.der()));
        let pem = cert.cert.pem();
        let server =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.cert.der().clone()],
                    PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
                )
                .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = requests.clone();
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let log = log.clone();
                let handler = handler.clone();
                tokio::spawn(async move {
                    let Ok(socket) = acceptor.accept(socket).await else {
                        return;
                    };
                    let handle = |name: String, value: Value| {
                        log.lock().unwrap().push((name.clone(), value.clone()));
                        handler(&name, &value)
                    };
                    if rpc {
                        let mut ws = accept_hdr_async(socket, |req: &Request, res: Response| {
                            assert_eq!(req.uri().path(), "/api/current");
                            Ok(res)
                        })
                        .await
                        .unwrap();
                        while let Some(Ok(Message::Text(message))) = ws.next().await {
                            let request: Value = serde_json::from_str(&message).unwrap();
                            let (status, result) = handle(
                                request["method"].as_str().unwrap().to_owned(),
                                request["params"].clone(),
                            );
                            let mut reply = json!({"jsonrpc":"2.0","id":request["id"]});
                            if status == 404 {
                                reply["error"] =
                                    json!({"code": -32601, "message": "Method not found"});
                            } else {
                                reply["result"] = result;
                            }
                            ws.send(Message::text(reply.to_string())).await.unwrap();
                        }
                    } else {
                        serve_rest(socket, handle).await;
                    }
                });
            }
        });
        Self {
            url,
            pin,
            pem,
            requests,
            task,
        }
    }

    fn env(&self, mode: &'static str) -> [(&str, &str); 5] {
        [
            ("STORAGE_BACKEND", "truenas"),
            ("TRUENAS_URL", &self.url),
            ("TRUENAS_API_KEY", "synthetic-test-key"),
            ("TRUENAS_TLS_SHA256_FINGERPRINT", &self.pin),
            ("TRUENAS_API_MODE", mode),
        ]
    }
}

async fn serve_rest<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    socket: S,
    handle: impl FnOnce(String, Value) -> (u16, Value),
) {
    let mut socket = BufReader::new(socket);
    let mut line = String::new();
    socket.read_line(&mut line).await.unwrap();
    let first = line
        .trim_end()
        .strip_suffix(" HTTP/1.1")
        .unwrap()
        .to_owned();
    let mut authorized = false;
    let mut length = 0;
    loop {
        line.clear();
        if socket.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
            break;
        }
        let line = line.trim_end().to_ascii_lowercase();
        if line == "authorization: bearer synthetic-test-key" {
            authorized = true;
        }
        if let Some(v) = line.strip_prefix("content-length: ") {
            length = v.parse().unwrap();
        }
    }
    assert!(authorized);
    let mut body = vec![0; length];
    socket.read_exact(&mut body).await.unwrap();
    let value = if length == 0 {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap()
    };
    let (status, reply) = handle(first, value);
    let reply = reply.to_string();
    let response = format!(
        "HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
        reply.len()
    );
    socket.write_all(response.as_bytes()).await.unwrap();
    socket.shutdown().await.unwrap();
}

fn pool_record() -> Value {
    json!([{"id":1,"name":"tank","status":"ONLINE","size":200,"allocated":50,"free":150,
        "fragmentation":"13%","scan":{"function":"SCRUB","state":"FINISHED","end_time":{"$date":1700000000000_u64},"bytes_processed":21},
        "topology":{"data":[{"name":"mirror-0","status":"ONLINE","stats":{"read_errors":0},
            "children":[{"path":"/dev/sda","stats":{"write_errors":2,"checksum_errors":3}}]}]}
    }])
}

#[tokio::test]
async fn truenas_rest_pin_ca_reads_events_and_writes() {
    let failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let state = failed.clone();
    let nas = TlsMock::start(false, move |request, body| {
        let value = match request.split('?').next().unwrap() {
            "GET /api/v2.0/pool" => pool_record(),
            "GET /api/v2.0/disk" => json!([{"name":"sda","model":"NAS disk","serial":"TEST-SERIAL"}]),
            "POST /api/v2.0/disk/temperatures" => {
                assert_eq!(body["names"], json!(["sda"]));
                json!({"sda":44})
            }
            "POST /api/v2.0/disk/smart_attributes" => {
                assert_eq!(body, "sda");
                smart(2, true, 44, 80)["ata_smart_attributes"]["table"].clone()
            }
            "GET /api/v2.0/pool/dataset" => json!([{"name":"tank/a","used":{"parsed":50},"referenced":{"parsed":20},
                "quota":{"parsed":100},"compressratio":{"parsed":"2.00x"}}]),
            "GET /api/v2.0/zfs/snapshot" => {
                assert!(request.contains("extra.properties="));
                json!([{"name":"tank/a@x","properties":{"used":{"parsed":10},"creation":{"parsed":1700000000}}}])
            }
            "GET /api/v2.0/alert/list" if state.load(std::sync::atomic::Ordering::Relaxed) =>
                json!([{"id":"1","level":"WARNING","formatted":"Pool issue"}]),
            "GET /api/v2.0/replication" if state.load(std::sync::atomic::Ordering::Relaxed) =>
                json!([{"id":2,"name":"mirror","state":{"state":"ERROR","job":{"id":11}}}]),
            "GET /api/v2.0/service" => json!([{"service":"cifs","state":"RUNNING","enable":true}]),
            "GET /api/v2.0/sharing/smb" => json!([{"id":1,"name":"test","path":"/mnt/tank/test","enabled":true}]),
            "GET /api/v2.0/alert/list" | "GET /api/v2.0/replication" | "GET /api/v2.0/sharing/nfs" | "GET /api/v2.0/pool/snapshottask" => json!([]),
            "POST /api/v2.0/zfs/snapshot" => {
                assert_eq!(body, &json!({"dataset":"tank/a","name":"feno-a","recursive":false,"vmware_sync":false}));
                json!({"id":"tank/a@feno-a"})
            }
            "POST /api/v2.0/pool/scrub/scrub" => {
                assert_eq!(body, &json!({"name":"tank","action":"START"}));
                json!(5)
            }
            _ => panic!("unexpected request: {request}"),
        };
        (200, value)
    }).await;

    let mut wrong = nas.env("rest");
    let wrong_pin = "0".repeat(64);
    wrong[3].1 = &wrong_pin;
    let mut wrong = StdioMcp::start(&wrong).await;
    let reply = wrong
        .request(
            "tools/call",
            json!({"name":"list_pools_and_vdevs","arguments":{}}),
        )
        .await;
    assert_eq!(reply["result"]["isError"], true);
    assert!(nas.requests.lock().unwrap().is_empty());

    let env = nas.env("rest");
    let mut mcp = StdioMcp::start(&env).await;
    let all = mcp.call("list_pools_and_vdevs", json!({})).await;
    assert_eq!(all["truenas"][0]["capacity_pct"], 25.0);
    assert_eq!(all["truenas"][0]["last_scrub_at"], "2023-11-14T22:13:20Z");
    assert!(all["truenas"][0]["last_scrub_repaired_bytes"].is_null());
    assert_eq!(all["truenas"][0]["vdevs"][1]["cksum"], 3);
    let disks = mcp
        .call("check_disks_smart", json!({"disk_filter":"TEST-SERIAL"}))
        .await;
    assert_eq!(disks["truenas"][0]["reallocated_sectors"], 2);
    assert_eq!(disks["truenas"][0]["temperature_c"], 44.0);
    assert!(disks["truenas"][0]["passed"].is_null());
    let datasets = mcp
        .call(
            "list_datasets_and_snapshots",
            json!({"dataset_prefix":"tank/"}),
        )
        .await;
    assert_eq!(datasets["truenas"][0]["snapshot_used_bytes"], 10);
    assert_eq!(datasets["truenas"][0]["latest_snapshot"], "tank/a@x");
    let base = mcp
        .poll("replication_or_alert.failed", json!({}), None, 10)
        .await;
    failed.store(true, std::sync::atomic::Ordering::Relaxed);
    let reply = mcp
        .poll(
            "replication_or_alert.failed",
            json!({}),
            Some(&base["result"]["cursor"]),
            10,
        )
        .await;
    assert_eq!(
        reply["result"]["events"].as_array().unwrap().len(),
        2,
        "{reply}"
    );
    let existing = mcp
        .poll("replication_or_alert.failed", json!({}), None, 10)
        .await;
    assert_eq!(existing["result"]["events"], json!([]), "{existing}");
    assert!(existing["result"]["cursor"].is_string());
    let nas_tool = mcp.call("list_nas_alerts_and_shares", json!({})).await;
    assert_eq!(nas_tool["truenas"]["alerts"][0]["level"], "WARNING");
    assert_eq!(nas_tool["truenas"]["services"][0]["state"], "RUNNING");
    assert_eq!(nas_tool["truenas"]["smb_shares"][0]["name"], "test");

    let dir = tempfile::tempdir().unwrap();
    let ca_file = dir.path().join("nas.pem");
    fs::write(&ca_file, &nas.pem).unwrap();
    let mut ca_env = env.to_vec();
    ca_env.remove(3);
    ca_env.extend([
        ("TRUENAS_CA_CERT_PATH", ca_file.to_str().unwrap()),
        ("STORAGE_ALLOW_WRITES", "true"),
    ]);
    let mut writable = StdioMcp::start(&ca_env).await;
    let snap = writable
        .call(
            "create_zfs_snapshot_or_scrub",
            json!({"action":"snapshot","target":"tank/a","snap_suffix":"a"}),
        )
        .await;
    assert_eq!(snap["result"]["snapshot"], "tank/a@feno-a");
    let scrub = writable
        .call(
            "create_zfs_snapshot_or_scrub",
            json!({"action":"start_scrub","target":"tank"}),
        )
        .await;
    assert_eq!(scrub["result"]["job_id"], 5);
}

#[tokio::test]
async fn truenas_jsonrpc_pin_auth_and_snapshot_method_compatibility() {
    let nas = TlsMock::start(true, |method, params| match method {
        "auth.login_with_api_key" => {
            assert_eq!(params, &json!(["synthetic-test-key"]));
            (200, json!(true))
        }
        "pool.query" => (200, pool_record()),
        "pool.dataset.query" => (200, json!([{"name": "tank/a","used":{"parsed":20}}])),
        "pool.snapshot.query" => (200, json!([])),
        "zfs.resource.query" => {
            assert_eq!(params[0]["paths"], json!(["tank/a"]));
            (
                200,
                json!([{"name":"tank/a","properties":{"referenced":{"value":12}}}]),
            )
        }
        "pool.snapshot.create" => (404, Value::Null),
        "zfs.snapshot.create" => {
            assert_eq!(params[0]["dataset"], "tank/a");
            assert_eq!(params[0]["name"], "feno-a");
            (200, json!({"id":"tank/a@feno-a"}))
        }
        _ => panic!("unexpected RPC method: {method}"),
    })
    .await;
    let mut env = nas.env("jsonrpc").to_vec();
    env.push(("STORAGE_ALLOW_WRITES", "true"));
    let mut mcp = StdioMcp::start(&env).await;
    assert_eq!(
        mcp.call("list_pools_and_vdevs", json!({})).await["truenas"][0]["state"],
        "ONLINE"
    );
    let datasets = mcp
        .call("list_datasets_and_snapshots", json!({"sort_by":"refer"}))
        .await;
    assert_eq!(datasets["truenas"][0]["referenced_bytes"], 12);
    let snap = mcp
        .call(
            "create_zfs_snapshot_or_scrub",
            json!({"action":"snapshot","target":"tank/a","snap_suffix":"a"}),
        )
        .await;
    assert_eq!(snap["result"]["snapshot"], "tank/a@feno-a");
}

#[tokio::test]
async fn auto_combines_backends_and_uses_cached_smart_when_unprivileged() {
    let dir = tempfile::tempdir().unwrap();
    shell_fixture(&dir, "smartctl", "exit 2");
    fs::write(
        dir.path().join("sda.json"),
        smart(1, true, 42, 100).to_string(),
    )
    .unwrap();
    let nas = TlsMock::start(false, |request, _| match request {
        "GET /api/v2.0/disk" => (
            200,
            json!([{"name":"sda","model":"Remote NAS","serial":"REMOTE"}]),
        ),
        "POST /api/v2.0/disk/temperatures" => (200, json!({"sda":35})),
        "POST /api/v2.0/disk/smart_attributes" => (404, json!(null)),
        _ => panic!("unexpected request: {request}"),
    })
    .await;
    let mut env = nas.env("rest").to_vec();
    env.remove(0);
    env.extend([
        ("PATH", dir.path().to_str().unwrap()),
        ("STORAGE_SMART_STATE_DIR", dir.path().to_str().unwrap()),
        ("STORAGE_ALLOW_WRITES", "true"),
    ]);
    let mut mcp = StdioMcp::start(&env).await;
    assert!(nas.requests.lock().unwrap().is_empty());
    let ambiguous = mcp
        .request(
            "tools/call",
            json!({"name":"create_zfs_snapshot_or_scrub",
        "arguments":{"action":"start_scrub","target":"tank"}}),
        )
        .await;
    assert_eq!(ambiguous["result"]["isError"], true);
    assert!(ambiguous.to_string().contains("both backends"));
    assert!(nas.requests.lock().unwrap().is_empty());
    let disks = mcp.call("check_disks_smart", json!({})).await;
    assert_eq!(disks["local"][0]["reallocated_sectors"], 1);
    assert_eq!(disks["truenas"][0]["temperature_c"], 35.0);
    assert!(disks["truenas"][0]["reallocated_sectors"].is_null());
}
