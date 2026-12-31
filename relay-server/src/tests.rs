//! All sockets use loopback and ephemeral ports. No network discovery.
use super::*;
use serde_json::{json, Value};
use tokio::{
    net::TcpListener,
    time::{sleep, timeout},
};
use tokio_tungstenite::{connect_async, tungstenite::Message as Frame};

mod enrollment;

const TOKEN: &str = "fixture-only";
const LIMIT: Duration = Duration::from_secs(10);

struct Lab {
    state: RelayState,
    addr: std::net::SocketAddr,
    client: reqwest::Client,
    server: tokio::task::JoinHandle<()>,
    _dir: tempfile::TempDir,
    device: TcpListener,
    tls: tokio_rustls::TlsAcceptor,
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.state.sessions.shutdown();
        self.server.abort();
    }
}

impl Lab {
    async fn new(pending: Duration, active: Duration) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let device = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let identity = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der())
                .into(),
        )
        .unwrap();
        let mut host = DeviceInfo::new("127.0.0.1", 16992);
        host.id = "test".into();
        host.cert_fingerprint = pem_fingerprint(&identity.cert.pem()).unwrap();
        let key = [8; 32];
        let cred = CredentialEntry {
            device_id: host.id.clone(),
            username: "admin".into(),
            password_encrypted: crypto::encrypt(&key, "synthetic").unwrap(),
        };
        let state = RelayState {
            devices: Arc::new(Mutex::new(vec![host])),
            sessions: Sessions::default(),
            snapshot: Arc::default(),
            #[cfg(test)]
            discovery: vec![DeviceInfo::new("127.0.0.2", 16992)],
            #[cfg(test)]
            flush_pause: Arc::default(),
            pending_ttl: pending,
            active_ttl: active,
            redirect_port: device.local_addr().unwrap().port(),
            credentials: Arc::new(Mutex::new(HashMap::from([("test".into(), cred)]))),
            crypto_key: Arc::new(key),
            auth_token: Some(Arc::from(TOKEN)),
            tls_fingerprint: Arc::from("fixture"),
            data_dir: Some(dir.path().into()),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router(state.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(LIMIT)
            .build()
            .unwrap();
        Self {
            state,
            addr,
            client,
            server,
            _dir: dir,
            device,
            tls: tokio_rustls::TlsAcceptor::from(Arc::new(config)),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
    async fn post(&self, path: &str, body: Value) -> Value {
        let reply = self
            .client
            .post(self.url(path))
            .header("X-Relay-Token", TOKEN)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), 200, "{path}");
        reply.json().await.unwrap()
    }
    async fn start(&self, kind: &str) -> (String, String) {
        let reply = self
            .post(&format!("/api/{kind}/start"), json!({"deviceId":"test"}))
            .await;
        let url = reply["wsUrl"].as_str().unwrap();
        assert!(url.starts_with(&format!("/ws/{kind}?session=")));
        assert!(!url.contains(TOKEN));
        (
            reply["sessionId"].as_str().unwrap().into(),
            format!("ws://{}{url}", self.addr),
        )
    }
    async fn empty(&self) {
        timeout(Duration::from_secs(2), async {
            while self.state.sessions.len() != 0 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("session leak");
    }

    async fn negotiate(&self, kind: &str) -> tokio_rustls::server::TlsStream<TcpStream> {
        let (tcp, _) = self.device.accept().await.unwrap();
        let mut s = self.tls.accept(tcp).await.unwrap();
        let protocol = if kind == "kvm" {
            Protocol::Kvm
        } else {
            Protocol::Sol
        };
        async fn expect(s: &mut tokio_rustls::server::TlsStream<TcpStream>, expected: Vec<u8>) {
            let mut actual = vec![0; expected.len()];
            s.read_exact(&mut actual).await.unwrap();
            assert_eq!(actual, expected);
        }
        expect(&mut s, cira::build_start_session(protocol)).await;
        s.write_all(&[0x11, 0, 0, 0]).await.unwrap();
        s.write_all(&[0; 9]).await.unwrap();
        expect(&mut s, cira::build_auth_query_methods()).await;
        s.write_all(&[0x14, 0, 0, 0, 0, 2, 0, 0, 0, 1, 4])
            .await
            .unwrap();
        expect(&mut s, cira::build_auth_query_digest("admin")).await;
        s.write_all(b"\x14\x01\0\0\x04\x0c\0\0\0\x03lab\x02ab\x04auth")
            .await
            .unwrap();
        let mut header = [0; 9];
        s.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], 0x13);
        let mut response = vec![0; u32::from_le_bytes(header[5..].try_into().unwrap()) as usize];
        s.read_exact(&mut response).await.unwrap();
        assert!(response.starts_with(b"\x05admin"));
        s.write_all(&[0x14, 0, 0, 0, 4, 0, 0, 0, 0]).await.unwrap();
        if kind == "kvm" {
            expect(&mut s, cira::build_kvm_start()).await;
        } else {
            expect(&mut s, cira::build_sol_settings(1)).await;
            let mut settings_resp = [0u8; 23];
            settings_resp[0] = cira::OP_SETTINGS_RESPONSE;
            s.write_all(&settings_resp).await.unwrap();
            expect(&mut s, cira::build_serial_state(2)).await;
        }
        s
    }
}

fn rfb_server_init(width: u16, height: u16) -> Vec<u8> {
    let mut init = Vec::new();
    init.extend_from_slice(&width.to_be_bytes());
    init.extend_from_slice(&height.to_be_bytes());
    init.extend_from_slice(&[8, 8, 0, 1]);
    init.extend_from_slice(&7u16.to_be_bytes());
    init.extend_from_slice(&7u16.to_be_bytes());
    init.extend_from_slice(&3u16.to_be_bytes());
    init.extend_from_slice(&[5, 2, 0, 0, 0, 0]);
    init.extend_from_slice(&0u32.to_be_bytes());
    init
}

fn rfb_raw_update() -> Vec<u8> {
    // FramebufferUpdate with one 2x1 RAW tile: RGB332 red then green.
    let mut update = vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0];
    update.extend_from_slice(&[0xe0, 0x1c]);
    update
}

async fn read_rfb_bytes(
    device: &mut tokio_rustls::server::TlsStream<TcpStream>,
    len: usize,
) -> Vec<u8> {
    let mut buf = vec![0; len];
    device.read_exact(&mut buf).await.unwrap();
    buf
}

async fn expect_rfb_bytes(
    device: &mut tokio_rustls::server::TlsStream<TcpStream>,
    expected: &[u8],
) {
    let actual = read_rfb_bytes(device, expected.len()).await;
    assert_eq!(actual, expected);
}

/// Complete the RFB 3.8 exchange the relay drives after `negotiate` returns.
async fn complete_rfb_handshake(
    device: &mut tokio_rustls::server::TlsStream<TcpStream>,
    width: u16,
    height: u16,
) {
    device.write_all(b"RFB 003.008\n").await.unwrap();
    expect_rfb_bytes(device, b"RFB 003.008\n").await;
    device.write_all(&[2, 1, 128]).await.unwrap();
    expect_rfb_bytes(device, &[1]).await;
    device.write_all(&[0, 0, 0, 0]).await.unwrap();
    expect_rfb_bytes(device, &[1]).await;
    device
        .write_all(&rfb_server_init(width, height))
        .await
        .unwrap();
    let encodings = read_rfb_bytes(device, 16).await;
    assert_eq!(encodings[0], 2, "SetEncodings");
    assert_eq!(&encodings[2..4], &3u16.to_be_bytes());
    let pixel_format = read_rfb_bytes(device, 20).await;
    assert_eq!(pixel_format[0], 0, "SetPixelFormat");
    assert_eq!(&pixel_format[4..8], &[8, 8, 0, 1]);
    let request = read_rfb_bytes(device, 10).await;
    assert_eq!(request[0], 3, "FramebufferUpdateRequest");
    assert_eq!(request[1], 1, "incremental request");
    assert_eq!(&request[6..8], &width.to_be_bytes());
    assert_eq!(&request[8..10], &height.to_be_bytes());
}

fn assert_relay_kvm_frame(bytes: &[u8], width: u32, height: u32, sequence: u64, rgba: &[u8]) {
    assert_eq!(&bytes[..4], b"KVM1");
    assert_eq!(u32::from_be_bytes(bytes[4..8].try_into().unwrap()), width);
    assert_eq!(u32::from_be_bytes(bytes[8..12].try_into().unwrap()), height);
    assert_eq!(
        u64::from_be_bytes(bytes[12..20].try_into().unwrap()),
        sequence
    );
    assert_eq!(bytes.len(), 20 + rgba.len());
    assert_eq!(&bytes[20..], rgba);
}

/// Skip periodic refresh messages on the device side and match one pointer event.
/// The first refresh tick may race with input, so either order is accepted.
async fn expect_refresh_and_pointer(
    device: &mut tokio_rustls::server::TlsStream<TcpStream>,
    expected: &[u8],
) {
    let mut saw_refresh = false;
    let mut saw_pointer = false;
    while !(saw_refresh && saw_pointer) {
        let kind = read_rfb_bytes(device, 1).await[0];
        match kind {
            3 => {
                let _ = read_rfb_bytes(device, 9).await;
                saw_refresh = true;
            }
            4 => {
                // First ticker refresh is two no-op KeyEvents plus a FUR.
                let _ = read_rfb_bytes(device, 25).await;
                saw_refresh = true;
            }
            5 => {
                assert!(!saw_pointer, "unexpected extra pointer event");
                let mut actual = vec![5];
                actual.extend_from_slice(&read_rfb_bytes(device, 5).await);
                assert_eq!(actual, expected);
                saw_pointer = true;
            }
            other => panic!("unexpected RFB client message type {other}"),
        }
    }
}

async fn denied(url: &str) {
    match connect_async(url).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(r)) => assert_eq!(r.status(), 401),
        _ => panic!("expected denied upgrade"),
    }
}

#[tokio::test]
async fn protected_routes_require_token_and_upgrades_require_matching_single_use_grant() {
    timeout(LIMIT, async {
        let lab = Lab::new(LIMIT, LIMIT).await;
        assert_eq!(
            lab.client
                .get(lab.url("/health"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        for path in [
            "/api/devices",
            "/api/discover",
            "/api/credentials",
            "/api/credentials/validate",
            "/api/devices/certificate",
            "/api/wsman/proxy",
            "/api/ider/start",
            "/api/ider/stop",
            "/api/kvm/start",
            "/api/kvm/stop",
            "/api/serial/start",
            "/api/serial/stop",
        ] {
            for token in [None, Some("wrong"), Some(TOKEN)] {
                let mut req = lab
                    .client
                    .post(lab.url(path))
                    .json(&json!({"range":"invalid"}));
                if let Some(t) = token {
                    req = req.header("X-Relay-Token", t);
                }
                assert_eq!(
                    req.send().await.unwrap().status() == 401,
                    token != Some(TOKEN),
                    "{path}"
                );
            }
        }
        let mut disabled = lab.state.clone();
        disabled.auth_token = None;
        assert!(!disabled.is_authenticated(&HeaderMap::new()));
        let (id, url) = lab.start("kvm").await;
        denied(&url.replace(&id, "other")).await;
        denied(&url.replace("/kvm", "/serial")).await;
        denied(&format!("{url}wrong")).await;
        let (a, b) = tokio::join!(connect_async(&url), connect_async(&url));
        assert_ne!(a.is_ok(), b.is_ok());
        let (ws, _) = a.or(b).unwrap();
        denied(&url).await;
        let device = lab.negotiate("kvm").await;
        drop(ws);
        lab.empty().await;
        drop(device);
        let (_, url) = lab.start("serial").await;
        assert!(!lab
            .client
            .get(url.replacen("ws:", "http:", 1))
            .send()
            .await
            .unwrap()
            .status()
            .is_success());
        lab.empty().await;
        denied(&url).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reconnect_both_streams_after_close_device_loss_and_explicit_stop() {
    timeout(Duration::from_secs(20), async {
        let lab = Lab::new(LIMIT, LIMIT).await;
        for kind in ["kvm", "serial"] {
            for end in ["client", "device", "stop", "client"] {
                let (id, url) = lab.start(kind).await;
                let (mut ws, _) = connect_async(&url).await.unwrap();
                let mut device = lab.negotiate(kind).await;
                if kind == "kvm" {
                    complete_rfb_handshake(&mut device, 2, 1).await;
                    let input = [5, 1, 0, 10, 0, 20];
                    ws.send(Frame::Binary(input.to_vec().into()))
                        .await
                        .unwrap();
                    expect_refresh_and_pointer(&mut device, &input).await;
                    device.write_all(&rfb_raw_update()).await.unwrap();
                    let frame = ws.next().await.unwrap().unwrap().into_data();
                    assert_relay_kvm_frame(&frame, 2, 1, 1, &[0xe0, 0, 0, 255, 0, 0xe0, 0, 255]);
                } else {
                    ws.send(Frame::Binary(b"ok".as_slice().into()))
                        .await
                        .unwrap();
                    let expected = cira::build_sol_data(3, b"ok");
                    let mut buf = vec![0; expected.len()];
                    device.read_exact(&mut buf).await.unwrap();
                    assert_eq!(buf, expected);
                    device.write_all(&[0x2a, 0, 0, 0, 0]).await.unwrap();
                    device
                        .write_all(&[
                            0, 0, 0, 2, 0, 65, 66, 0x2b, 0, 0, 0, 0, 0, 0, 0, 0x2a, 0, 0, 0, 0, 0,
                            0, 0, 1, 0, 67,
                        ])
                        .await
                        .unwrap();
                    if end == "device" {
                        let mut heartbeat = [0; 8];
                        device.read_exact(&mut heartbeat).await.unwrap();
                        assert_eq!(heartbeat.to_vec(), cira::build_keepalive(4));
                    }
                    let mut data = Vec::new();
                    while data.len() < 3 {
                        data.extend(ws.next().await.unwrap().unwrap().into_data());
                    }
                    assert_eq!(data, b"ABC");
                }
                match end {
                    "client" => ws.close(None).await.unwrap(),
                    "device" => drop(device),
                    _ => {
                        assert_eq!(
                            lab.post(&format!("/api/{kind}/stop"), json!({"sessionId":id}))
                                .await["status"],
                            "ok"
                        );
                        assert!(!matches!(ws.next().await, Some(Ok(Frame::Binary(_)))));
                    }
                }
                lab.empty().await;
                denied(&url).await;
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn relay_kvm_fake_cira_peer_delivers_rfb_frames_and_input_end_to_end() {
    timeout(Duration::from_secs(15), async {
        let lab = Lab::new(LIMIT, LIMIT).await;
        let (_id, url) = lab.start("kvm").await;
        let (mut ws, _) = connect_async(&url).await.unwrap();
        let mut device = lab.negotiate("kvm").await;

        // Fake CIRA peer: keepalive then a fragmented 0x41 opener.
        device
            .write_all(&[cira::OP_SERVER_KEEPALIVE, 0, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let opener = [cira::OP_KVM_DATA_START, 0, 0, 0, 0, 0, 0, 0];
        device.write_all(&opener[..3]).await.unwrap();
        device.write_all(&opener[3..]).await.unwrap();
        complete_rfb_handshake(&mut device, 2, 1).await;

        // Fragmented FramebufferUpdate must decode into one KVM1 frame.
        let update = rfb_raw_update();
        device.write_all(&update[..5]).await.unwrap();
        device.write_all(&update[5..]).await.unwrap();
        let message = timeout(Duration::from_secs(2), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(message.is_binary());
        assert_relay_kvm_frame(
            &message.into_data(),
            2,
            1,
            1,
            &[0xe0, 0, 0, 255, 0, 0xe0, 0, 255],
        );

        // Client RFB input goes back to the device alongside refresh requests.
        let input = [5, 1, 0, 10, 0, 20];
        ws.send(Frame::Binary(input.to_vec().into()))
            .await
            .unwrap();
        expect_refresh_and_pointer(&mut device, &input).await;

        // A malformed RFB message ends the session instead of forwarding raw bytes.
        device.write_all(&[0x7f]).await.unwrap();
        let closed = timeout(Duration::from_secs(2), ws.next()).await.unwrap();
        match closed {
            None | Some(Ok(Frame::Close(_))) | Some(Err(_)) => {}
            Some(Ok(other)) => panic!("unexpected frame after malformed RFB: {other:?}"),
        }
        lab.empty().await;
        ws.close(None).await.ok();
        drop(device);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn expired_stopped_and_shutdown_sessions_cannot_attach() {
    timeout(LIMIT, async {
        let lab = Lab::new(Duration::from_millis(150), Duration::from_millis(200)).await;
        let (_, url) = lab.start("kvm").await;
        lab.empty().await;
        denied(&url).await;
        let (id, url) = lab.start("serial").await;
        lab.post("/api/serial/stop", json!({"sessionId":id})).await;
        denied(&url).await;
        for shutdown in [false, true] {
            let (_, url) = lab.start("kvm").await;
            let (mut ws, _) = connect_async(&url).await.unwrap();
            let _device = lab.negotiate("kvm").await;
            if shutdown {
                lab.state.sessions.shutdown();
            }
            assert!(!matches!(ws.next().await, Some(Ok(Frame::Binary(_)))));
            lab.empty().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn flutter_device_lifecycle_and_wsman_actions() {
    timeout(Duration::from_secs(20), exercise_api())
        .await
        .unwrap();
}

async fn exercise_api() {
    let lab = Lab::new(LIMIT, LIMIT).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let actions = Arc::new(Mutex::new(Vec::new()));
    let log = actions.clone();
    async fn soap(
        State(log): State<Arc<Mutex<Vec<String>>>>,
        headers: HeaderMap,
        body: String,
    ) -> Response {
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if !auth.starts_with("Digest ") || auth.contains("rejected") {
            return (
                StatusCode::UNAUTHORIZED,
                [(
                    "www-authenticate",
                    r#"Digest realm="lab", nonce="fixture", qop="auth", algorithm=MD5"#,
                )],
            )
                .into_response();
        }
        log.lock().await.push(body.clone());
        if body.contains("urn:uncertain") {
            return (StatusCode::INTERNAL_SERVER_ERROR,"<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope'><s:Body><s:Fault><s:Reason><s:Text>Timeout</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>").into_response();
        }
        if body.contains("BrokenRead") {
            return (StatusCode::INTERNAL_SERVER_ERROR,"<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope'><s:Body><s:Fault><s:Reason><s:Text>Access Denied</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>").into_response();
        }
        "<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope'><s:Body><SystemName>Desk</SystemName><InstanceID>AMT</InstanceID><VersionString>16.1</VersionString><SessionID>fixture-media</SessionID><ReturnValue>0</ReturnValue></s:Body></s:Envelope>".into_response()
    }
    let app = Router::new()
        .route("/wsman", get(soap).post(soap))
        .with_state(log);
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let creds = json!({"host":"127.0.0.1","port":port,"useTls":false,"username":"admin","password":"placeholder"});
    let discovery = lab
        .post("/api/discover", json!({"range":"127.0.0.2"}))
        .await;
    assert_eq!(discovery, json!({"status":"ok","count":2}));
    let added = lab.post("/api/devices", creds.clone()).await;
    let device = &added["device"];
    let id = device["id"].as_str().unwrap();
    assert_eq!(device["httpPort"], port);
    assert_eq!(device["amtVersion"], "16.1");
    assert_eq!(device["ipAddress"], "127.0.0.1");
    assert_eq!(device["useTls"], false);
    assert!(device["lastSeen"].is_number() && device["managementMode"].is_string());
    let list = lab
        .client
        .get(lab.url("/api/devices"))
        .header("X-Relay-Token", TOKEN)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert!(list["devices"].as_array().unwrap().contains(device));
    assert!(!list.to_string().contains("placeholder"));
    assert_eq!(
        lab.post("/api/credentials/validate", creds.clone()).await["status"],
        "ok"
    );
    let mut changed = creds.clone();
    changed["username"] = json!("rejected");
    let bad = lab
        .client
        .post(lab.url("/api/credentials/validate"))
        .header("X-Relay-Token", TOKEN)
        .json(&changed)
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 401);
    changed["username"] = json!("updated");
    assert_eq!(lab.post("/api/credentials", changed).await["status"], "ok");
    let stored = lab
        .state
        .devices
        .lock()
        .await
        .iter()
        .find(|d| d.id == id)
        .unwrap()
        .clone();
    assert_eq!(
        lookup_credentials(&lab.state, &stored).await.unwrap().0,
        "updated"
    );
    for (action, status) in [
        ("Get@urn:fixture", "ok"),
        ("RequestState@urn:power", "ok"),
        ("RequestState@urn:uncertain", "fault"),
        ("BrokenRead@urn:fixture", "fault"),
    ] {
        let result = lab
            .post(
                "/api/wsman/proxy",
                json!({"deviceId":id,"action":action,"body":"<Fixture/>"}),
            )
            .await;
        assert_eq!(result["status"], status, "{result}");
    }
    assert_eq!(
        actions
            .lock()
            .await
            .iter()
            .filter(|body| body.contains("urn:uncertain"))
            .count(),
        1,
        "uncertain write was replayed"
    );
    let media = lab
        .post(
            "/api/ider/start",
            json!({"deviceId":id,"isoPath":"fixture.iso"}),
        )
        .await;
    assert_eq!(media["status"], "Attached", "{media}");
    assert_eq!(media["sessionId"], "fixture-media");
    assert_eq!(
        lab.post(
            &format!("/api/ider/stop?deviceId={id}"),
            json!({"sessionId":media["sessionId"]})
        )
        .await["status"],
        "ok"
    );
    let seen = actions.lock().await.join("");
    for op in [
        "RequestState",
        "StartMediaFamily",
        "StopMediaFamily",
        "EndSession",
        "fixture.iso",
    ] {
        assert!(seen.contains(op), "{op}");
    }
    server.abort();
    let _ = server.await;
    let failed = lab
        .client
        .post(lab.url("/api/devices"))
        .header("X-Relay-Token", TOKEN)
        .json(&creds)
        .send()
        .await
        .unwrap();
    assert_eq!(failed.status(), 502);
    let bad = lab
        .client
        .post(lab.url("/api/kvm/start"))
        .header("X-Relay-Token", TOKEN)
        .json(&json!({"deviceId":5}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 422);
    assert_eq!(
        lab.post("/api/serial/start", json!({"deviceId":"missing"}))
            .await["status"],
        "error"
    );
    for status in [200, 404] {
        let response = lab
            .client
            .delete(lab.url(&format!("/api/devices?deviceId={id}")))
            .header("X-Relay-Token", TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), status);
    }
    assert!(lookup_credentials(&lab.state, &stored).await.is_none());
}

#[tokio::test]
async fn restart_preserves_pins_credentials_and_identity_but_never_live_grants() {
    timeout(LIMIT, async {
        let lab = Lab::new(LIMIT, LIMIT).await;
        let (_, url) = lab.start("serial").await;
        let pin = lab.state.devices.lock().await[0].cert_fingerprint.clone();
        let mut state = lab.state.clone();
        state.discovery = vec![DeviceInfo::new("127.0.0.1", 16992)];
        run_discovery_scan(&state, None).await;
        flush_state(&state).await.unwrap();
        let path = state_file_path(state.data_dir.as_ref().unwrap());
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("synthetic") && !raw.contains("ticket"));
        let mut restarted = Lab::new(LIMIT, LIMIT).await;
        restarted.state.data_dir = state.data_dir.clone();
        restarted.state.devices.lock().await.clear();
        restarted.state.credentials.lock().await.clear();
        load_persisted_state(&restarted.state).await.unwrap();
        let device = restarted.state.devices.lock().await[0].clone();
        assert_eq!(device.id, "test");
        assert_eq!(device.cert_fingerprint, pin);
        assert_eq!(
            lookup_credentials(&restarted.state, &device)
                .await
                .unwrap()
                .1,
            "synthetic"
        );
        denied(&url.replace(&lab.addr.to_string(), &restarted.addr.to_string())).await;
        let mut wrong = restarted.state.clone();
        wrong.crypto_key = Arc::new([9; 32]);
        assert!(load_persisted_state(&wrong).await.is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), raw);
        std::fs::write(&path, "broken").unwrap();
        assert!(load_persisted_state(&restarted.state).await.is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "broken");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn direct_and_proxied_tls_require_the_approved_leaf_and_allow_explicit_recovery() {
    timeout(Duration::from_secs(15), exercise_trust())
        .await
        .unwrap();
}

async fn exercise_trust() {
    let lab = Lab::new(LIMIT, LIMIT).await;
    let port = lab.state.redirect_port;
    let approved = lab.state.devices.lock().await[0].cert_fingerprint.clone();
    let changed = "ab".repeat(32);
    let direct = |pin: Option<String>| {
        amt_manager_core::api::wsman_request(
            "127.0.0.1".into(),
            port,
            "admin".into(),
            "fixture".into(),
            true,
            pin,
            "Get".into(),
            "urn:fixture".into(),
            None,
            None,
        )
    };
    let proxy = || {
        lab.post(
            "/api/wsman/proxy",
            json!({"deviceId":"test","action":"Get@urn:fixture","body":""}),
        )
    };

    {
        let mut devices = lab.state.devices.lock().await;
        let host = &mut devices[0];
        host.use_tls = true;
        host.https_port = port;
        host.cert_fingerprint.clear();
    }
    assert!(direct(None).await.is_err());
    assert_eq!(proxy().await["status"], "error");
    assert!(amt_manager_core::sol::build_tls_config(None).is_err());
    assert!(amt_manager_core::sol::build_tls_config(Some("malformed")).is_err());
    let (_, url) = lab.start("serial").await;
    let (mut ws, _) = connect_async(url).await.unwrap();
    assert!(!matches!(ws.next().await, Some(Ok(Frame::Binary(_)))));
    lab.empty().await;

    // A new certificate must not update the saved pin automatically.
    lab.state.devices.lock().await[0]
        .cert_fingerprint
        .clone_from(&changed);
    let handshake = || async {
        let (stream, _) = lab.device.accept().await.unwrap();
        lab.tls.accept(stream).await
    };
    let (result, peer) = tokio::join!(direct(Some(changed.clone())), handshake());
    assert!(result.is_err() && peer.is_err());
    let (result, peer) = tokio::join!(proxy(), handshake());
    assert_eq!(result["status"], "error");
    assert!(peer.is_err());
    for kind in ["kvm", "serial"] {
        let (_, url) = lab.start(kind).await;
        let (mut ws, _) = connect_async(url).await.unwrap();
        assert!(handshake().await.is_err());
        assert!(!matches!(ws.next().await, Some(Ok(Frame::Binary(_)))));
        lab.empty().await;
    }
    assert_eq!(lab.state.devices.lock().await[0].cert_fingerprint, changed);
    // Model deliberate operator approval following out-of-band verification.
    lab.state.devices.lock().await[0]
        .cert_fingerprint
        .clone_from(&approved);
    let serve = || async {
        let tls = handshake().await.unwrap();
        let app = Router::new().route(
            "/wsman",
            post(|| async { "<Envelope><Body>ready</Body></Envelope>" }),
        );
        let builder =
            hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
        builder
            .serve_connection(
                hyper_util::rt::TokioIo::new(tls),
                hyper_util::service::TowerToHyperService::new(app),
            )
            .await
            .unwrap();
    };
    let (result, ()) = tokio::join!(direct(Some(approved)), serve());
    assert!(result.unwrap().xml.contains("ready"));
    let (result, ()) = tokio::join!(proxy(), serve());
    assert_eq!(result["status"], "ok", "{result}");
    let (_, url) = lab.start("serial").await;
    let (ws, _) = connect_async(url).await.unwrap();
    let _peer = lab.negotiate("serial").await;
    drop(ws);
    lab.empty().await;
}

#[derive(Clone, Default)]
struct PowerFixture {
    reads: Arc<std::sync::atomic::AtomicUsize>,
    writes: Arc<std::sync::atomic::AtomicUsize>,
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

async fn power_device(
    State(fake): State<PowerFixture>,
    headers: HeaderMap,
    body: String,
) -> Response {
    use std::sync::atomic::Ordering::SeqCst;
    if !headers.contains_key("authorization") {
        assert!(!body.contains("RequestState"));
        return (
            StatusCode::UNAUTHORIZED,
            [(
                "www-authenticate",
                r#"Digest realm="lab", nonce="fixture", qop="auth", algorithm=MD5"#,
            )],
        )
            .into_response();
    }
    if body.contains("CIM_AssociatedPowerManagementService") {
        let reply = match fake.reads.fetch_add(1, SeqCst) {
            0 => "<EnumerationContext>first</EnumerationContext>",
            1 => {
                assert!(body.contains(">first</e:EnumerationContext>"));
                "<Items><Name>page</Name></Items><EnumerationContext>next&amp;last</EnumerationContext>"
            }
            _ => {
                assert!(body.contains(">next&amp;last</e:EnumerationContext>"));
                "<Items><PowerState>2</PowerState></Items><EndOfSequence />"
            }
        };
        return format!("<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope'><s:Body>{reply}</s:Body></s:Envelope>").into_response();
    }
    assert!(body.contains("RequestState"));
    assert!(
        body.contains("xmlns:e=\"http://intel.com/wbem/wscim/1/amt-schema/1/AMT_PowerService\"")
    );
    match fake.writes.fetch_add(1, SeqCst) {
        0 => {
            fake.started.notify_one();
            fake.release.notified().await;
            // Drop the reply body after the write has already taken effect.
            let broken = futures_util::stream::once(async {
                Err::<String, _>(std::io::Error::other("fixture disconnected"))
            });
            axum::body::Body::from_stream(broken).into_response()
        }
        1 => {
            "<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope'><s:Body><ReturnValue>0</ReturnValue></s:Body></s:Envelope>".into_response()
        }
        3 => "<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope'><s:Body><s:Fault><s:Reason><s:Text>Denied</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>".into_response(),
        4 => "<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope'><s:Body><Name>Fault indicator</Name><ReturnValue>0</ReturnValue></s:Body></s:Envelope>".into_response(),
        5 => "<s:Envelope><ReturnValue>0</ReturnValue>".into_response(),
        _ => {
            "<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope'><s:Body><ReturnValue>2</ReturnValue></s:Body></s:Envelope>".into_response()
        }
    }
}

#[tokio::test]
async fn power_delivery_and_audit() {
    for direct in [false, true] {
        timeout(LIMIT, exercise_power(direct)).await.unwrap();
    }
}

async fn exercise_power(direct: bool) {
    use std::sync::atomic::Ordering::SeqCst;
    let lab = Lab::new(LIMIT, LIMIT).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    lab.state.devices.lock().await[0].http_port = port;
    let fake = PowerFixture::default();
    let app = Router::new()
        .route("/wsman", post(power_device))
        .with_state(fake.clone());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let dir = lab._dir.path();
    let call = |body: Value| {
        let lab = &lab;
        async move {
            if direct {
                let caller = if body["denied"] == true {
                    Caller::Unauthenticated
                } else {
                    Caller::Local
                };
                let mut client = AmtWsmanClient::new(
                    "127.0.0.1",
                    port,
                    "admin",
                    &uuid::Uuid::new_v4().to_string(),
                    false,
                )
                .unwrap();
                let op = serde_json::from_value(body).unwrap();
                serde_json::to_value(power::execute(dir, caller, &mut client, op).await.unwrap())
                    .unwrap()
            } else {
                lab.post("/api/power", body).await
            }
        }
    };
    let input = |command: &str| json!({"requestId":uuid::Uuid::new_v4().to_string(),"deviceId":"test","command":command});
    if direct {
        let mut denied = input("On");
        denied["denied"] = json!(true);
        assert_eq!(call(denied).await["outcome"], "denied");
        assert_eq!(fake.writes.load(SeqCst), 0);
    }
    let first = input("ForceRestart");
    let (lost, ()) = tokio::join!(call(first.clone()), async {
        fake.started.notified().await;
        let duplicate = call(first.clone()).await;
        assert_eq!(duplicate["outcome"], "pending");
        assert_eq!(duplicate["replayed"], true);
        assert_eq!(call(input("ForceRestart")).await["outcome"], "busy");
        assert_eq!(fake.writes.load(SeqCst), 1);
        fake.release.notify_one();
    });
    assert_eq!(lost["outcome"], "unknown");
    assert_eq!(call(first.clone()).await["replayed"], true);
    assert_eq!(
        call(input("ForceRestart")).await["outcome"],
        "checkRequired"
    );
    let retry = || {
        let mut req = input("ForceRestart");
        req["retryOf"] = first["requestId"].clone();
        req
    };
    assert_eq!(call(retry()).await["outcome"], "conflict");
    let status = call(input("Status")).await;
    assert_eq!(status["powerState"], 2);
    assert_eq!(fake.reads.load(SeqCst), 3);
    assert_eq!(status["retryOf"], first["requestId"]);
    assert_eq!(fake.writes.load(SeqCst), 1);
    let second = retry();
    assert_eq!(call(second.clone()).await["outcome"], "accepted");
    assert_eq!(call(second).await["replayed"], true);
    assert_eq!(
        call(input("ForceRestart")).await["outcome"],
        "checkRequired"
    );
    assert_eq!(call(input("ForceOff")).await["outcome"], "rejected");
    assert_eq!(call(input("secret xml")).await["outcome"], "invalid");
    if !direct {
        let mut missing = input("On");
        missing["deviceId"] = json!("missing");
        assert_eq!(call(missing).await["outcome"], "denied");
        let bypass = lab.client.post(lab.url("/api/wsman/proxy")).header("X-Relay-Token", TOKEN)
            .json(&json!({"deviceId":"test","action":"RequestState@urn:AMT_PowerService","body":"<PowerState/>"}))
            .send().await.unwrap();
        assert_eq!(bypass.status(), 403);
        assert_eq!(
            lab.client
                .post(lab.url("/api/power"))
                .json(&input("On"))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
    }
    assert_eq!(fake.writes.load(SeqCst), 3);
    for (index, (command, outcome)) in [
        ("Off", "rejected"),
        ("On", "accepted"),
        ("ForceOff", "unknown"),
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(call(input(command)).await["outcome"], *outcome);
        assert_eq!(fake.writes.load(SeqCst), index + 4);
    }
    let path = dir.join("power-audit.sqlite3");
    let db = rusqlite::Connection::open(&path).unwrap();
    let mut query = db
        .prepare("SELECT outcome FROM audit ORDER BY seq")
        .unwrap();
    let rows: Vec<String> = query
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut expected = vec![
        "unknown",
        "replayed",
        "busy",
        "replayed",
        "checkRequired",
        "conflict",
        "observed",
        "accepted",
        "replayed",
        "checkRequired",
        "rejected",
        "invalid",
    ];
    if direct {
        expected.insert(0, "denied");
    } else {
        expected.extend(["denied", "denied"]);
    }
    expected.extend(["rejected", "accepted", "unknown"]);
    assert_eq!(rows, expected);
    let bytes = std::fs::read(path).unwrap();
    for secret in [TOKEN, "synthetic", "secret xml", "127.0.0.1", "Envelope"] {
        assert!(!String::from_utf8_lossy(&bytes).contains(secret));
    }
    server.abort();
}

#[tokio::test]
async fn request_limits_preserve_inventory_and_cleanup_capacity() {
    let lab = Lab::new(LIMIT, LIMIT).await;
    let post = |path: &str| {
        lab.client
            .post(lab.url(path))
            .header("X-Relay-Token", TOKEN)
    };
    for (path, max) in [("/api/devices", 16384), ("/api/wsman/proxy", 524288)] {
        let reply = post(path).body(vec![0; max + 1]).send().await.unwrap();
        assert_eq!(reply.status(), 413);
    }
    for i in 0..7 {
        let reply = post("/api/discover")
            .json(&json!({"range":"127.0.0.2"}))
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), if i < 6 { 200 } else { 429 });
    }
    let mut last = String::new();
    for _ in 0..limits::SESSIONS {
        (last, _) = lab.start("kvm").await;
    }
    let busy = post("/api/kvm/start")
        .json(&json!({"deviceId":"test"}))
        .send()
        .await
        .unwrap();
    assert_eq!(busy.status(), 503);
    lab.post("/api/kvm/stop", json!({"sessionId":last})).await;
    lab.start("serial").await;
    let list = lab
        .client
        .get(lab.url("/api/devices"))
        .header("X-Relay-Token", TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(list.status(), 200);
}

#[test]
fn private_by_default_and_explicit_management_ip() {
    assert_eq!(
        relay_address(None, None).unwrap().to_string(),
        "127.0.0.1:3001"
    );
    assert_eq!(
        relay_address(Some("192.0.2.20"), Some("8443"))
            .unwrap()
            .to_string(),
        "192.0.2.20:8443"
    );
    assert_eq!(
        relay_address(Some("::1"), None).unwrap().to_string(),
        "[::1]:3001"
    );
    assert!(relay_address(Some("bad-address"), None).is_err());
}

#[tokio::test]
async fn rotation_rehearsal_keeps_a_restorable_snapshot_until_verified() {
    let original = Lab::new(LIMIT, LIMIT).await;
    flush_state(&original.state).await.unwrap();
    let source = original.state.data_dir.as_ref().unwrap();
    let before = std::fs::read(state_file_path(source)).unwrap();
    let mut staged = Lab::new(LIMIT, LIMIT).await;
    staged.state.data_dir = Some(source.clone());
    load_persisted_state(&staged.state).await.unwrap();
    let next = Arc::new([9; 32]);
    for record in staged.state.credentials.lock().await.values_mut() {
        let password =
            crypto::decrypt(&staged.state.crypto_key, &record.password_encrypted).unwrap();
        record.password_encrypted = crypto::encrypt(&next, &password).unwrap();
    }
    staged.state.crypto_key = next;
    // A blocked staging path simulates an interrupted write. Never modify the source.
    staged.state.data_dir = Some(state_file_path(source));
    assert!(flush_state(&staged.state).await.is_err());
    assert_eq!(std::fs::read(state_file_path(source)).unwrap(), before);

    let dest = tempfile::tempdir().unwrap();
    staged.state.data_dir = Some(dest.path().into());
    flush_state(&staged.state).await.unwrap();
    let rotated = std::fs::read_to_string(state_file_path(dest.path())).unwrap();
    assert_ne!(rotated.as_bytes(), before);
    assert!(!rotated.contains("synthetic") && !rotated.contains(TOKEN));
    let mut restarted = Lab::new(LIMIT, LIMIT).await;
    restarted.state.data_dir = staged.state.data_dir.clone();
    restarted.state.credentials.lock().await.clear();
    assert!(load_persisted_state(&restarted.state).await.is_err());
    assert!(restarted.state.credentials.lock().await.is_empty());
    for state in [&staged.state, &original.state] {
        restarted.state.data_dir = state.data_dir.clone();
        restarted.state.crypto_key = state.crypto_key.clone();
        restarted.state.credentials.lock().await.clear();
        load_persisted_state(&restarted.state).await.unwrap();
        let device = restarted.state.devices.lock().await[0].clone();
        assert!(
            lookup_credentials(&restarted.state, &device)
                .await
                .unwrap()
                .1
                == "synthetic"
        );
    }
}

#[test]
fn constant_time_eq_compares_full_digests() {
    assert!(constant_time_eq("", ""));
    assert!(constant_time_eq("secret-token", "secret-token"));
    assert!(!constant_time_eq("secret-token", "secret-tokeN"));
    assert!(!constant_time_eq("Secret-token", "secret-token"));
    assert!(!constant_time_eq("short", "short-extended"));
    assert!(!constant_time_eq("a", ""));
    assert!(constant_time_eq(&"x".repeat(4096), &"x".repeat(4096)));
    assert!(!constant_time_eq(
        &"x".repeat(4096),
        &format!("{}y", "x".repeat(4095))
    ));
}

#[test]
fn validate_host_accepts_ip_and_rfc1123_and_rejects_malformed_inputs() {
    assert_eq!(validate_host("127.0.0.1").unwrap().url_host(), "127.0.0.1");
    assert_eq!(
        validate_host("127.0.0.1").unwrap().server_name().unwrap(),
        rustls::pki_types::ServerName::IpAddress(
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap().into()
        )
    );
    let v6 = validate_host("2001:0db8::1").unwrap();
    assert_eq!(v6.canonical(), "2001:db8::1");
    assert_eq!(v6.url_host(), "[2001:db8::1]");
    assert_eq!(
        v6.server_name().unwrap(),
        rustls::pki_types::ServerName::IpAddress(
            "2001:db8::1".parse::<std::net::IpAddr>().unwrap().into()
        )
    );
    let host = validate_host("AMT-01.Lab.LOCAL").unwrap();
    assert_eq!(host.canonical(), "amt-01.lab.local");
    assert_eq!(host.url_host(), "amt-01.lab.local");
    assert!(matches!(
        host.server_name().unwrap(),
        rustls::pki_types::ServerName::DnsName(_)
    ));
    assert!(validate_host("1host").is_ok());

    let too_long_label = "a".repeat(64);
    let too_long_host = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(63)
    );
    for bad in [
        "",
        "127.1",
        "0177.0.0.1",
        "2130706433",
        "foo.123",
        "0x7f000001",
        "0X7f000001",
        "127.0.0.0x1",
        "0x7f.0.0.1",
        "127.0.0.1/evil",
        "amt.local?x=1",
        "amt.local#frag",
        "user@amt.local",
        "amt.local:16992",
        "[::1]",
        "fe80::1%eth0",
        "amt.local\r\nX-Test: 1",
        " amt.local",
        "amt.local ",
        "amt.local\0",
        "-bad.local",
        "bad-.local",
        "a..b",
        ".a.b",
        "a.b.",
        "exämple.local",
        too_long_label.as_str(),
        too_long_host.as_str(),
    ] {
        assert!(
            validate_host(bad).is_err(),
            "expected rejection for {bad:?}"
        );
    }
}

#[tokio::test]
async fn case_insensitive_host_and_save_credentials_resolves_port_zero() {
    timeout(LIMIT, async {
        let lab = Lab::new(LIMIT, LIMIT).await;
        {
            let mut devices = lab.state.devices.lock().await;
            devices[0].ip_address = "AMT.LAB.LOCAL".into();
            devices[0].http_port = 16992;
            devices[0].https_port = 16993;
        }
        let (use_tls, resolved) = resolve_endpoint_port(0, Some(true));
        assert_eq!((use_tls, resolved), (true, 16993));
        assert_eq!(
            find_registered_device_index(
                &lab.state.devices.lock().await,
                "amt.lab.local",
                use_tls,
                resolved,
            ),
            Some(0)
        );
        // Active session must be revoked when updating credentials with mixed-case host + port 0.
        let (_, url) = lab.start("kvm").await;
        assert_eq!(
            lab.post(
                "/api/credentials",
                json!({
                    "host": "amt.Lab.LOCAL",
                    "port": 0,
                    "useTls": true,
                    "username": "rotated",
                    "password": "pw2",
                }),
            )
            .await["status"],
            "ok"
        );
        denied(&url).await;
        let stored = lab.state.devices.lock().await[0].clone();
        assert_eq!(
            lookup_credentials(&lab.state, &stored).await.unwrap(),
            ("rotated".into(), "pw2".into())
        );
        assert!(!lab
            .state
            .credentials
            .lock()
            .await
            .contains_key("amt.lab.local:0"));

        // Unregistered host with port 0 resolves fallback key to :16992 (not :0).
        assert_eq!(
            lab.post(
                "/api/credentials",
                json!({
                    "host": "New-Host.LOCAL",
                    "port": 0,
                    "useTls": false,
                    "username": "u",
                    "password": "p",
                }),
            )
            .await["status"],
            "ok"
        );
        let creds = lab.state.credentials.lock().await;
        assert!(creds.contains_key("new-host.local:16992"));
        assert!(!creds.contains_key("new-host.local:0"));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn host_validation_blocks_ingress_and_defensive_dial_paths() {
    timeout(LIMIT, async {
        let lab = Lab::new(LIMIT, LIMIT).await;
        for bad in [
            "127.0.0.1/evil",
            "user@127.0.0.1",
            "127.0.0.1:16992",
            "amt.local?a=1",
            "amt.local#x",
            "amt.local\r\nInjected: 1",
        ] {
            let body = json!({
                "host": bad,
                "port": 16992,
                "useTls": false,
                "username": "admin",
                "password": "pw",
            });
            // The observation endpoint accepts only the host and port.
            assert_eq!(
                lab.registration_status(
                    "/api/devices/certificate",
                    json!({"host": bad, "port": 16993}),
                )
                .await,
                StatusCode::BAD_REQUEST,
            );
            for path in [
                "/api/devices",
                "/api/credentials/validate",
                "/api/credentials",
            ] {
                let res = lab
                    .client
                    .post(lab.url(path))
                    .header("X-Relay-Token", TOKEN)
                    .json(&body)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{path} {bad:?}");
            }
        }
        // Defensive check in device_client when stored host is corrupted.
        lab.state.devices.lock().await[0].ip_address = "127.0.0.1/evil".into();
        let err = device_client(&lab.state, "test").await.err().unwrap();
        assert!(err.status().is_success()); // JSON error envelope matches existing device_client contract
        let err_body = axum::body::to_bytes(err.into_body(), 4096).await.unwrap();
        assert!(String::from_utf8_lossy(&err_body).contains("Invalid host"));

        // Defensive check in open_redirection before dialing.
        let bad_session = KvmSessionState {
            device_host: "user@127.0.0.1".into(),
            username: "admin".into(),
            password: "pw".into(),
            protocol: Protocol::Sol,
            cert_pin: Some("ab".repeat(32)),
        };
        assert!(
            open_redirection(&bad_session, lab.state.redirect_port, "SOL", "s1")
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn open_redirection_supports_ipv6_loopback_with_bracketed_socket_and_ip_servername() {
    let Ok(device) = TcpListener::bind("[::1]:0").await else {
        // IPv6 loopback disabled on host.
        return;
    };
    let port = device.local_addr().unwrap().port();
    let identity = rcgen::generate_simple_self_signed(vec!["::1".into()]).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![identity.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let pin = pem_fingerprint(&identity.cert.pem()).unwrap();
    let session = KvmSessionState {
        device_host: "::1".into(),
        username: "admin".into(),
        password: "synthetic".into(),
        protocol: Protocol::Kvm,
        cert_pin: Some(pin),
    };
    let peer = async {
        let (tcp, _) = device.accept().await.unwrap();
        let mut s = tls.accept(tcp).await.unwrap();
        let mut req = vec![0; cira::build_start_session(Protocol::Kvm).len()];
        s.read_exact(&mut req).await.unwrap();
        s.write_all(&[0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut q = vec![0; cira::build_auth_query_methods().len()];
        s.read_exact(&mut q).await.unwrap();
        s.write_all(&[0x14, 0, 0, 0, 0, 2, 0, 0, 0, 1, 4])
            .await
            .unwrap();
        let mut d = vec![0; cira::build_auth_query_digest("admin").len()];
        s.read_exact(&mut d).await.unwrap();
        s.write_all(b"\x14\x01\0\0\x04\x0c\0\0\0\x03lab\x02ab\x04auth")
            .await
            .unwrap();
        let mut hdr = [0; 9];
        s.read_exact(&mut hdr).await.unwrap();
        let mut resp = vec![0; u32::from_le_bytes(hdr[5..].try_into().unwrap()) as usize];
        s.read_exact(&mut resp).await.unwrap();
        s.write_all(&[0x14, 0, 0, 0, 4, 0, 0, 0, 0]).await.unwrap();
        let mut start = vec![0; cira::build_kvm_start().len()];
        s.read_exact(&mut start).await.unwrap();
        assert_eq!(start, cira::build_kvm_start());
    };
    let (conn, ()) = timeout(LIMIT, async {
        tokio::join!(open_redirection(&session, port, "KVM", "v6"), peer)
    })
    .await
    .unwrap();
    assert!(conn.is_ok());
}

#[tokio::test]
async fn serve_connection_closes_stalled_init_and_idle_h2_without_cutting_long_requests() {
    timeout(LIMIT, async {
        let (_drain_tx, drain_rx) = tokio::sync::watch::channel(false);
        let init_timeout = Duration::from_millis(120);
        let ka_interval = Duration::from_millis(120);
        let ka_timeout = Duration::from_millis(120);
        let peer: std::net::SocketAddr = "127.0.0.1:12345".parse().unwrap();

        let slow_app = Router::new()
            .route("/health", get(|| async { "ok" }))
            .route(
                "/slow",
                get(|| async {
                    sleep(Duration::from_millis(250)).await;
                    "done"
                }),
            );

        // 1. Byte-0 silent client closes at init_timeout.
        let (server_io, _client_io) = tokio::io::duplex(4096);
        let start = tokio::time::Instant::now();
        serve_connection(
            server_io,
            slow_app.clone(),
            peer,
            drain_rx.clone(),
            init_timeout,
            ka_interval,
            ka_timeout,
        )
        .await;
        assert!(start.elapsed() < Duration::from_secs(2));

        // 2. Partial HTTP/1 headers close at init_timeout.
        let (server_io, mut client_io) = tokio::io::duplex(4096);
        client_io.write_all(b"GET /health HTTP/1.").await.unwrap();
        let start = tokio::time::Instant::now();
        serve_connection(
            server_io,
            slow_app.clone(),
            peer,
            drain_rx.clone(),
            init_timeout,
            ka_interval,
            ka_timeout,
        )
        .await;
        assert!(start.elapsed() < Duration::from_secs(2));

        // 3. HTTP/2 preface without SETTINGS closes at init_timeout.
        let (server_io, mut client_io) = tokio::io::duplex(4096);
        client_io
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        let start = tokio::time::Instant::now();
        serve_connection(
            server_io,
            slow_app.clone(),
            peer,
            drain_rx.clone(),
            init_timeout,
            ka_interval,
            ka_timeout,
        )
        .await;
        assert!(start.elapsed() < Duration::from_secs(2));

        // 4. Post-handshake idle HTTP/2 client that ignores PINGs closes on keep-alive timeout.
        // Use a long init_timeout so only HTTP/2 keep-alive can close this connection.
        let (server_io, mut client_io) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(serve_connection(
            server_io,
            slow_app.clone(),
            peer,
            drain_rx.clone(),
            Duration::from_secs(5),
            ka_interval,
            ka_timeout,
        ));
        // Send H2 preface + empty SETTINGS frame + SETTINGS ACK after reading server SETTINGS.
        client_io
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
            .await
            .unwrap();
        let mut saw_settings = false;
        let mut saw_ping = false;
        let mut server_frame = [0u8; 9];
        while !saw_ping {
            client_io.read_exact(&mut server_frame).await.unwrap();
            let len = ((server_frame[0] as usize) << 16)
                | ((server_frame[1] as usize) << 8)
                | server_frame[2] as usize;
            let mut payload = vec![0u8; len];
            if len > 0 {
                client_io.read_exact(&mut payload).await.unwrap();
            }
            match server_frame[3] {
                0x04 if server_frame[4] & 0x01 == 0 => {
                    saw_settings = true;
                    // ACK server SETTINGS, then ignore all PING frames.
                    client_io
                        .write_all(&[0, 0, 0, 0x04, 0x01, 0, 0, 0, 0])
                        .await
                        .unwrap();
                }
                0x06 if server_frame[4] & 0x01 == 0 => {
                    assert_eq!(len, 8);
                    saw_ping = true;
                }
                _ => {}
            }
        }
        assert!(saw_settings && saw_ping);
        let start = tokio::time::Instant::now();
        server_task.await.unwrap();
        assert!(start.elapsed() < Duration::from_secs(2));
        drop(client_io);

        // 5. Legitimate slow request (250ms > 120ms init_timeout) succeeds.
        let (server_io, mut client_io) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(serve_connection(
            server_io,
            slow_app,
            peer,
            drain_rx.clone(),
            init_timeout,
            ka_interval,
            ka_timeout,
        ));
        client_io
            .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        client_io.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("200 OK") && text.contains("done"), "{text}");
        server_task.await.unwrap();

        // 6. Live WebSocket upgrade stays open longer than init_timeout.
        let ws_app = Router::new().route(
            "/ws/echo",
            get(|ws: WebSocketUpgrade| async move {
                ws.on_upgrade(|mut socket| async move {
                    while let Some(Ok(msg)) = socket.next().await {
                        if let Message::Binary(data) = msg {
                            let _ = socket.send(Message::Binary(data)).await;
                        }
                    }
                })
            }),
        );
        let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_listener.local_addr().unwrap();
        let ws_server = tokio::spawn(async move {
            let (tcp, peer) = ws_listener.accept().await.unwrap();
            serve_connection(
                tcp,
                ws_app,
                peer,
                drain_rx,
                init_timeout,
                ka_interval,
                ka_timeout,
            )
            .await;
        });
        let (mut ws, _) = connect_async(format!("ws://{ws_addr}/ws/echo"))
            .await
            .unwrap();
        sleep(Duration::from_millis(250)).await;
        ws.send(Frame::Binary(b"still-alive".as_slice().into()))
            .await
            .unwrap();
        assert_eq!(
            ws.next().await.unwrap().unwrap().into_data(),
            b"still-alive".as_slice()
        );
        ws.close(None).await.unwrap();
        ws_server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unauth_ws_does_not_burn_upgrade_budget_and_get_body_headers_reject_immediately() {
    timeout(LIMIT, async {
        let lab = Lab::new(LIMIT, LIMIT).await;
        // Spam > 60 invalid WS requests (rejected budget is 60/min).
        for i in 0..61 {
            let res = lab
                .client
                .get(lab.url("/ws/kvm?session=missing&ticket=wrong"))
                .send()
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                if i < 60 {
                    StatusCode::UNAUTHORIZED
                } else {
                    StatusCode::TOO_MANY_REQUESTS
                },
                "iteration {i}"
            );
        }
        // Missing query params also hit rejected budget (429 now), not upgrades.
        let missing = lab.client.get(lab.url("/ws/kvm")).send().await.unwrap();
        assert_eq!(missing.status(), StatusCode::TOO_MANY_REQUESTS);

        // Valid ticket still upgrades because limits.upgrades was untouched.
        let (id, url) = lab.start("kvm").await;
        let (ws, _) = connect_async(&url).await.unwrap();
        let device = lab.negotiate("kvm").await;
        drop(ws);
        drop(device);
        lab.empty().await;

        // Raw GET requests with non-empty Content-Length or Transfer-Encoding
        // reject immediately with 413 without waiting 10s or consuming valid tickets.
        let (valid_id, valid_url) = lab.start("serial").await;
        let path_and_query = valid_url.split(&lab.addr.to_string()).nth(1).unwrap();
        for raw_req in [
            format!(
                "GET {path_and_query} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\n"
            ),
            format!(
                "GET {path_and_query} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n"
            ),
            "GET /health HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n"
                .to_string(),
            "GET /api/devices HTTP/1.1\r\nHost: localhost\r\nX-Relay-Token: fixture-only\r\nContent-Length: 10\r\n\r\n"
                .to_string(),
        ] {
            let start = tokio::time::Instant::now();
            let mut tcp = TcpStream::connect(lab.addr).await.unwrap();
            tcp.write_all(raw_req.as_bytes()).await.unwrap();
            let mut head = [0u8; 64];
            let n = timeout(Duration::from_secs(2), tcp.read(&mut head))
                .await
                .expect("request timed out waiting on body")
                .unwrap();
            let status_line = String::from_utf8_lossy(&head[..n]);
            assert!(
                status_line.starts_with("HTTP/1.1 413"),
                "expected 413, got {status_line:?}"
            );
            assert!(start.elapsed() < Duration::from_secs(2));
        }
        // Valid ticket was NOT burned by the rejected 413 requests.
        assert!(lab
            .state
            .sessions
            .can_claim(&valid_id, valid_url.split("ticket=").nth(1).unwrap(), Protocol::Sol));
        assert!(lab.state.sessions.len() >= 1 && !id.is_empty());
        lab.post("/api/serial/stop", json!({"sessionId": valid_id}))
            .await;
        lab.empty().await;

        // When limits.upgrades is saturated, attach() returns 503 without burning the ticket.
        let shared_limits = Arc::new(limits::Limits::default());
        let ws_router = Router::new()
            .route("/ws/kvm", get(handler_ws_kvm))
            .with_state((lab.state.clone(), shared_limits.clone()));
        let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_listener.local_addr().unwrap();
        let ws_server =
            tokio::spawn(async move { axum::serve(ws_listener, ws_router).await.unwrap() });
        let (busy_id, busy_url) = lab.start("kvm").await;
        let busy_ticket = busy_url.split("ticket=").nth(1).unwrap().to_string();
        let busy_ws_url = format!("ws://{ws_addr}/ws/kvm?session={busy_id}&ticket={busy_ticket}");
        let permits: Vec<_> = (0..8)
            .map(|_| shared_limits.admit_upgrade().unwrap())
            .collect();
        match connect_async(&busy_ws_url).await {
            Err(tokio_tungstenite::tungstenite::Error::Http(r)) => {
                assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
            }
            other => panic!("expected 503 when upgrades full, got {other:?}"),
        }
        assert!(lab
            .state
            .sessions
            .can_claim(&busy_id, &busy_ticket, Protocol::Kvm));
        drop(permits);
        let (ws, _) = connect_async(&busy_ws_url).await.unwrap();
        let device = lab.negotiate("kvm").await;
        drop(ws);
        drop(device);
        lab.empty().await;
        ws_server.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn flush_state_keeps_snapshot_lock_in_blocking_task_after_cancellation() {
    timeout(LIMIT, async {
        let lab = Lab::new(LIMIT, LIMIT).await;
        let pause = Arc::new(FlushPause {
            entered: tokio::sync::Notify::new(),
            release: Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new())),
        });
        *lab.state.flush_pause.lock().unwrap() = Some(pause.clone());

        {
            let mut fut = Box::pin(flush_state(&lab.state));
            // Poll until spawn_blocking has started and entered the blocking closure.
            let polled_once = tokio::select! {
                _ = &mut fut => panic!("flush_state finished before pause"),
                _ = pause.entered.notified() => true,
            };
            assert!(polled_once);
            // Dropping `fut` cancels flush_state while spawn_blocking is still running.
        }

        // Snapshot lock MUST remain held by the blocking task!
        assert!(
            lab.state.snapshot.try_lock().is_err(),
            "snapshot lock was released when flush_state future was cancelled"
        );

        // Release the blocking task and confirm the lock is released once it finishes.
        {
            let (lock, cvar) = &*pause.release;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        timeout(Duration::from_secs(2), async {
            while lab.state.snapshot.try_lock().is_err() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("snapshot lock was not released after blocking task finished");
        assert!(state_file_path(lab.state.data_dir.as_ref().unwrap()).exists());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn sol_waits_for_settings_response_and_increments_sequence_and_handles_write_error() {
    timeout(LIMIT, async {
        let lab = Lab::new(LIMIT, LIMIT).await;
        let (_, url) = lab.start("serial").await;
        let (mut ws, _) = connect_async(&url).await.unwrap();
        // Queue client data immediately before 0x21 arrives.
        ws.send(Frame::Binary(b"hi".as_slice().into()))
            .await
            .unwrap();

        let (tcp, _) = lab.device.accept().await.unwrap();
        let mut s = lab.tls.accept(tcp).await.unwrap();
        async fn expect(s: &mut tokio_rustls::server::TlsStream<TcpStream>, expected: Vec<u8>) {
            let mut actual = vec![0; expected.len()];
            s.read_exact(&mut actual).await.unwrap();
            assert_eq!(actual, expected);
        }
        expect(&mut s, cira::build_start_session(Protocol::Sol)).await;
        s.write_all(&[0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        expect(&mut s, cira::build_auth_query_methods()).await;
        s.write_all(&[0x14, 0, 0, 0, 0, 2, 0, 0, 0, 1, 4])
            .await
            .unwrap();
        expect(&mut s, cira::build_auth_query_digest("admin")).await;
        s.write_all(b"\x14\x01\0\0\x04\x0c\0\0\0\x03lab\x02ab\x04auth")
            .await
            .unwrap();
        let mut hdr = [0; 9];
        s.read_exact(&mut hdr).await.unwrap();
        let mut resp = vec![0; u32::from_le_bytes(hdr[5..].try_into().unwrap()) as usize];
        s.read_exact(&mut resp).await.unwrap();
        s.write_all(&[0x14, 0, 0, 0, 4, 0, 0, 0, 0]).await.unwrap();
        expect(&mut s, cira::build_sol_settings(1)).await;

        // Verify relay sends NOTHING (no 0x27, no 0x28, no 0x2B) before 0x21.
        let mut unexpected = [0u8; 1];
        assert!(
            timeout(Duration::from_millis(200), s.read(&mut unexpected))
                .await
                .is_err(),
            "relay transmitted SOL bytes before 0x21 SettingsResponse"
        );

        // Send 0x21 followed immediately by a 0x2A frame carrying "ok".
        let mut combined = [0u8; 23].to_vec();
        combined[0] = cira::OP_SETTINGS_RESPONSE;
        combined.extend_from_slice(&[0x2a, 0, 0, 0, 0, 0, 0, 0, 2, 0, b'o', b'k']);
        s.write_all(&combined).await.unwrap();

        // Relay must send 0x27 (seq 2), then queued "hi" as 0x28 (seq 3).
        expect(&mut s, cira::build_serial_state(2)).await;
        expect(&mut s, cira::build_sol_data(3, b"hi")).await;

        // Client receives trailing "ok" payload that arrived right after 0x21.
        let msg = ws.next().await.unwrap().unwrap().into_data();
        assert_eq!(msg, b"ok".as_slice());
        drop(ws);
        drop(s);
        lab.empty().await;

        // Server closing before 0x21 disconnects cleanly and frees lease.
        let (_, url) = lab.start("serial").await;
        let (mut ws, _) = connect_async(&url).await.unwrap();
        let (tcp, _) = lab.device.accept().await.unwrap();
        let mut s = lab.tls.accept(tcp).await.unwrap();
        expect(&mut s, cira::build_start_session(Protocol::Sol)).await;
        s.write_all(&[0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        expect(&mut s, cira::build_auth_query_methods()).await;
        s.write_all(&[0x14, 0, 0, 0, 0, 2, 0, 0, 0, 1, 4])
            .await
            .unwrap();
        expect(&mut s, cira::build_auth_query_digest("admin")).await;
        s.write_all(b"\x14\x01\0\0\x04\x0c\0\0\0\x03lab\x02ab\x04auth")
            .await
            .unwrap();
        let mut hdr = [0; 9];
        s.read_exact(&mut hdr).await.unwrap();
        let mut resp = vec![0; u32::from_le_bytes(hdr[5..].try_into().unwrap()) as usize];
        s.read_exact(&mut resp).await.unwrap();
        s.write_all(&[0x14, 0, 0, 0, 4, 0, 0, 0, 0]).await.unwrap();
        expect(&mut s, cira::build_sol_settings(1)).await;
        drop(s);
        assert!(!matches!(ws.next().await, Some(Ok(Frame::Binary(_)))));
        lab.empty().await;
        // Direct check of send_sol_serial_state: returns None on write_all error,
        // and wraps sequence around u32::MAX on success.
        struct BrokenWriter;
        impl tokio::io::AsyncWrite for BrokenWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "write failed",
                )))
            }
            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }
        assert!(send_sol_serial_state(&mut BrokenWriter, 2, "broken-write")
            .await
            .is_none());
        let mut ok_buf = Vec::new();
        assert_eq!(
            send_sol_serial_state(&mut ok_buf, u32::MAX, "wrap").await,
            Some(0)
        );
        assert_eq!(ok_buf, cira::build_serial_state(u32::MAX));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn sol_accumulator_caps_at_max_and_disconnects_on_overflow() {
    timeout(LIMIT, async {
        // Initial buffered overflow before waiting for 0x21.
        let mut empty_reader = tokio::io::empty();
        assert!(wait_for_sol_settings(
            &mut empty_reader,
            vec![0x2b; MAX_SOL_ACC + 1],
            "overflow-init",
            SOL_SETTINGS_TIMEOUT,
        )
        .await
        .is_none());

        // Mid-read overflow while waiting for 0x21.
        let mut mid_overflow = vec![0u8; 9 + MAX_SOL_ACC + 4096];
        mid_overflow[0] = cira::OP_AUTH_REPLY;
        mid_overflow[5..9].copy_from_slice(&(200_000u32).to_le_bytes());
        let mut mid_reader = std::io::Cursor::new(mid_overflow);
        assert!(wait_for_sol_settings(
            &mut mid_reader,
            Vec::new(),
            "overflow-mid-read",
            SOL_SETTINGS_TIMEOUT,
        )
        .await
        .is_none());

        // Timeout waiting for 0x21.
        let (mut pending_reader, _pending_writer) = tokio::io::duplex(64);
        let start = tokio::time::Instant::now();
        assert!(wait_for_sol_settings(
            &mut pending_reader,
            Vec::new(),
            "settings-timeout",
            Duration::from_millis(100),
        )
        .await
        .is_none());
        assert!(start.elapsed() < Duration::from_secs(2));

        // End-to-end: malformed 0x14 header with huge length field overflows downlink accumulator.
        let lab = Lab::new(LIMIT, LIMIT).await;
        let (_, url) = lab.start("serial").await;
        let (mut ws, _) = connect_async(&url).await.unwrap();
        let mut device = lab.negotiate("serial").await;
        let mut bad_auth = [0u8; 9];
        bad_auth[0] = cira::OP_AUTH_REPLY;
        bad_auth[5..9].copy_from_slice(&(200_000u32).to_le_bytes());
        device.write_all(&bad_auth).await.unwrap();
        let chunk = vec![0u8; 4096];
        for _ in 0..40 {
            if device.write_all(&chunk).await.is_err() {
                break;
            }
        }
        assert!(!matches!(ws.next().await, Some(Ok(Frame::Binary(_)))));
        lab.empty().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn add_device_resolves_port_zero_before_pin_guard_and_preserves_http_port() {
    // Pure helper checks cover port 0 resolution, case-insensitive pin-guard matching,
    // and preserving http_port when use_tls is false on port 16993 (no fixed port bind).
    assert_eq!(resolve_endpoint_port(0, Some(true)), (true, 16993));
    assert_eq!(resolve_endpoint_port(0, Some(false)), (false, 16992));
    assert_eq!(resolve_endpoint_port(0, None), (false, 16992));
    assert_eq!(resolve_endpoint_port(16993, None), (true, 16993));
    assert_eq!(resolve_endpoint_port(16993, Some(false)), (false, 16993));

    let fake_core = amt_manager_core::DeviceInfo {
        id: "core-id".into(),
        host: "127.0.0.1".into(),
        port: 16993,
        version: "16.1".into(),
        mode: "Out-of-band".into(),
        status: "Online".into(),
        mac_address: String::new(),
        serial_number: String::new(),
        manufacturer: "Intel".into(),
        model: "AMT".into(),
        firmware_version: String::new(),
        cert_fingerprint: String::new(),
        has_credentials: true,
    };
    let plain_16993 = build_device_record(&fake_core, "amt.lab.local", false);
    assert!(!plain_16993.use_tls);
    assert_eq!(plain_16993.http_port, 16993);

    let mut existing = build_device_record(&fake_core, "AMT.LAB.LOCAL", true);
    existing.https_port = 16993;
    let (use_tls, resolved) = resolve_endpoint_port(0, Some(true));
    assert_eq!(
        find_registered_device_index(&[existing], "amt.lab.local", use_tls, resolved),
        Some(0)
    );

    // End-to-end 409 Conflict pin-change guard on an ephemeral TLS port.
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_port = tls_listener.local_addr().unwrap().port();
    timeout(LIMIT, async {
        let lab = Lab::new(LIMIT, LIMIT).await;
        let make_tls = |cn: &str| {
            let id = rcgen::generate_simple_self_signed(vec![cn.into()]).unwrap();
            let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![id.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(id.signing_key.serialize_der()).into(),
            )
            .unwrap();
            (
                tokio_rustls::TlsAcceptor::from(Arc::new(cfg)),
                pem_fingerprint(&id.cert.pem()).unwrap(),
            )
        };
        async fn wsman_probe(headers: HeaderMap) -> Response {
            if !headers.contains_key("authorization") {
                return (
                    StatusCode::UNAUTHORIZED,
                    [(
                        "www-authenticate",
                        r#"Digest realm="lab", nonce="fixture", qop="auth", algorithm=MD5"#,
                    )],
                )
                    .into_response();
            }
            "<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope'><s:Body><SystemName>Desk</SystemName><InstanceID>AMT</InstanceID><VersionString>16.1</VersionString><ReturnValue>0</ReturnValue></s:Body></s:Envelope>".into_response()
        }
        let app = Router::new().route("/wsman", get(wsman_probe).post(wsman_probe));

        let (tls1, pin1) = make_tls("127.0.0.1");
        let (tls2, _pin2) = make_tls("127.0.0.1");
        {
            let mut devices = lab.state.devices.lock().await;
            devices[0].use_tls = true;
            devices[0].https_port = tls_port;
            devices[0].http_port = 16992;
            devices[0].cert_fingerprint = pin1;
        }
        drop(tls1);

        let tls_app = app.clone();
        let tls_server = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = tls_listener.accept().await else {
                    break;
                };
                let acceptor = tls2.clone();
                let app = tls_app.clone();
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let builder = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    );
                    let _ = builder
                        .serve_connection(
                            hyper_util::rt::TokioIo::new(stream),
                            hyper_util::service::TowerToHyperService::new(app),
                        )
                        .await;
                });
            }
        });

        let res = lab
            .client
            .post(lab.url("/api/devices"))
            .header("X-Relay-Token", TOKEN)
            .json(&json!({
                "host": "127.0.0.1",
                "port": tls_port,
                "useTls": true,
                "username": "admin",
                "password": "pw",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CONFLICT);
        tls_server.abort();
        let _ = tls_server.await;

        // End-to-end mixed-case hostname pin-change check isn't DNS-routable without /etc/hosts,
        // so also verify plaintext registration preserves an explicit ephemeral port.
        let plain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plain_port = plain_listener.local_addr().unwrap().port();
        let plain_server =
            tokio::spawn(async move { axum::serve(plain_listener, app).await.unwrap() });
        let added = lab
            .post(
                "/api/devices",
                json!({
                    "host": "127.0.0.1",
                    "port": plain_port,
                    "useTls": false,
                    "username": "admin",
                    "password": "pw",
                }),
            )
            .await;
        assert_eq!(added["device"]["useTls"], false);
        assert_eq!(added["device"]["httpPort"], plain_port);
        plain_server.abort();
    })
    .await
    .unwrap();
}
