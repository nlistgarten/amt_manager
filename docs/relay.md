# Set up a relay

Run the relay on a host that can reach the AMT controllers. Keep it on a trusted management network. Anyone with its shared token can manage all registered devices and stop sessions.

## Choose the network boundary

```text
Desktop ── local Rust core ──┬─ WS-MAN ──────────────► controller
                             └─ KVM, SOL ─────────────► redirection
Phone or relay client ── HTTPS / WSS ──► relay ──────► same device ports
                                         │
                                         └─ private state and power journal
```

- The desktop can use local device credentials and device certificate pins. The relay path gives the server access to credentials supplied during enrollment and validation. Protect each [credential store](homelab.md#protect-local-data) separately.
- HTTPS carries inventory, credentials, power requests and WS-MAN data. For IDER the caller supplies a media location. Use approved read-only images. Avoid credentials in URLs. The relay does not need broad filesystem access to serve an ISO library.
- WSS carries one-use console tickets and KVM video, keyboard, mouse or SOL serial data. The relay terminates both connections. Protect it like a console operator. The CIRA redirection code here initiates outbound device connections. This setup requires no inbound public CIRA service.
- Run one instance as a dedicated, unprivileged account. Give it execute access to the binary, read-only access to any supplied TLS files and exclusive read/write access to its data directory. On Unix use directory mode `0700` and file mode `0600`. Do not put state or tokens in the repository, command line or logs.
- For same-host use, allow no inbound LAN traffic. For remote clients allow TCP 3001, or your configured port, from approved clients to that one management address. Keep the relay off the public Internet. Allow outbound traffic only to managed addresses on TCP 16993 for TLS WS-MAN and 16995 for TLS redirection, plus required name resolution. Leave plaintext 16992 blocked unless you deliberately enable legacy HTTP in an isolated lab.
- Discovery is optional. RMCP sends UDP 623 to the selected range. The core also attempts SSDP multicast to `239.255.255.250:1900`, even with an explicit range. A range alone does not confine discovery. Restrict egress or add hosts manually. The token is shared across operators, so use firewall rules to constrain reachable targets.

## Start on loopback

Have your secret manager export a long random `RELAY_AUTH_TOKEN`. Keep the data directory private and outside the checkout. With Rust installed, run from the project root

```sh
umask 077
export RELAY_DATA_DIR="$HOME/.local/share/amt_manager-relay"
export RELAY_BIND=127.0.0.1
export RELAY_BACKGROUND_DISCOVERY=off
cargo run --locked --manifest-path relay-server/Cargo.toml
```

For an upgrade from an all-interface installation, set `RELAY_BIND` to the intended management IP before restarting or remote clients will lose access. Automatic discovery now requires explicit opt-in. On a phone, loopback points to the phone itself.

The listener uses HTTPS on port 3001. A missing or empty token prevents startup. Record the SHA-256 certificate fingerprint printed on the server. The generated certificate persists across restarts.

## Connect from another machine

1. Restrict inbound traffic to your trusted clients. Set `RELAY_BIND` to the host's management IP and restart. Leave automatic discovery disabled until you are ready to scan.
2. In **Settings**, enter the reachable HTTPS URL, for example `https://relay.mgmt.home.arpa:3001`, and the token.
3. Compare the displayed fingerprint with the server console before approving. A later mismatch blocks access. Verify any replacement independently. The relay pin and the [device pin](homelab.md) protect separate connections.

### Approve a managed device

Upgrade the app, native core and relay together. Direct enrollment stays local. When using the relay, first verify the relay certificate, then compare the **device** fingerprint with a trusted value from the device administrator. Cancel if you cannot verify it. A saved relay device pin cannot be overwritten by adding the device again.

For API clients, send only `host` and `port` to the authenticated `POST /api/devices/certificate` endpoint. It returns the observed SHA-256 fingerprint without using device credentials or enrolling the machine. After independent verification, supply `useTls: true` and `certificatePin` with the account and endpoint to `/api/credentials/validate` or `/api/devices`. Validation leaves the device list unchanged. Forwarded ports need explicit transport selection. A failed TLS connection never falls back to HTTP.

## Configuration

| Variable | Default and purpose |
| --- | --- |
| `RELAY_BIND` | `127.0.0.1`. Supply a numeric IPv4 or IPv6 address to listen elsewhere. Avoid wildcard addresses. |
| `RELAY_PORT` | `3001` for HTTPS and WSS |
| `RELAY_BACKGROUND_DISCOVERY` | `off`. Set `on` for a local scan at startup and every 120 seconds after completion. Manual discovery remains available. |
| `RELAY_AUTH_TOKEN` | Required shared secret for the [API](api.md) |
| `RELAY_DATA_DIR` | Platform app-data directory named `amt_manager-relay` |
| `RELAY_CRYPTO_KEY` | Optional 64 hex digits for stored credentials. Otherwise the relay generates `relay.key`. |
| `RELAY_TLS_CERT` and `RELAY_TLS_KEY` | Supply both PEM paths together or let the relay create `relay-cert.pem` and `relay-key.pem`. |

## First startup and recovery

On first launch the relay syncs each new file before publishing its name without overwriting existing files. On Unix it also syncs the containing directory. On other platforms it relies on the filesystem for directory durability after the file sync. Keep the data directory on reliable local storage and restrict it to the relay account.

While creating a self-signed identity, the relay keeps the private key in `.relay-tls.pending` until both PEM files are durable. **Treat this file as a private key.** If setup stops, preserve the whole directory, correct the storage problem and restart the same version. It can finish an interrupted setup with the staged key and reuse any certificate it published. Conflicting files or an incomplete pair without a pending key require recovery from a matching backup. Never delete a key to force startup.

## Certificates and planned renewal

For an operator identity, set `RELAY_TLS_CERT` to a PEM file with the leaf first, followed by its intermediates, and `RELAY_TLS_KEY` to the matching PEM private key. For a generated identity, keep both files together. An incomplete pair stops startup. Compare the fingerprint on the server with the one shown on the client before the first approval. The public health endpoint alone cannot establish trust.

1. Stop active sessions. Preserve the previous pair and obtain the new leaf fingerprint from the operator over an independent channel.
2. Stop the relay, replace both files, then restart. For a new self-signed identity, move the old pair to protected backup before starting. A previously pinned client should reject the replacement.
3. After verification, open **Settings → Pinned certificates**. Choose **Remove relay pin** for that host and port, confirm, then reconnect. Compare the new fingerprint before accepting. Device pins remain separate. If the fingerprint differs unexpectedly, stop and investigate.

## KVM WebSocket stream

KVM sessions use the same pinned CIRA/RFB contract as direct sessions. The relay strips leading CIRA framing (`0x2b` keepalives and the `0x41` data-transfer-start opener), drives the RFB 3.8 exchange with the controller, and writes RFB negotiation and refresh messages back to the device. Raw CIRA or AMT RUD bytes are not sent to clients.

Relay-to-client WebSocket binary messages are one decoded desktop snapshot each, using big-endian integers:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | ASCII magic `KVM1` (`0x4b 0x56 0x4d 0x31`) |
| 4 | 4 | `u32` width in pixels |
| 8 | 4 | `u32` height in pixels |
| 12 | 8 | `u64` frame sequence |
| 20 | width * height * 4 | row-major RGBA8888 pixels |

Client-to-relay binary messages are raw RFB keyboard and pointer messages and are forwarded to the device unchanged. Other WebSocket messages are ignored. The 1 MiB incoming frame limit below applies to client messages; outgoing decoded snapshots can be larger at high resolutions.

## Capacity and backpressure

Limits apply across clients of one relay. Each row shares one fixed 60-second window. The API checks authentication before charging an authorized route. GET, DELETE and WebSocket upgrades take no request body.

| Requests | Maximum POST body | In flight | Per minute |
| --- | --- | ---: | ---: |
| Health | None | 8 | 120 |
| WebSocket upgrades | None | 8 | 60 |
| Discovery | 16 KiB | 1 | 6 |
| WS-MAN proxy | 512 KiB | 12 | 1,200 |
| Power | 16 KiB | 4 | 60 |
| KVM, SOL and IDER stop | 16 KiB | 8 | 120 |
| Other API requests, including inventory, credentials and starts | 16 KiB | 16 | 240 |

An oversized request returns 413. Body reads time out after ten seconds with 408. A full request or session pool returns 503. Exhausting a rate budget returns 429. Invalid tokens have a separate allowance of 60 rejections per minute before throttling. Wait for capacity before retrying reads. Check the [journal](power.md) before repeating a write.

The listener tracks up to 128 connections and closes excess accepts. TLS handshakes have ten seconds and HTTP/1 headers have fifteen seconds. HTTP/2 allows 32 concurrent streams per connection. At most 16 pending and active KVM and serial sessions share the relay. Incoming WebSocket messages and frames are limited to 1 MiB each. These are local resource limits. Keep network access restricted.

## Back up and recover

Review the [backup inventory and restore checks](credential-recovery.md) first. Stop the relay cleanly. Active sessions end and the service allows up to ten seconds for requests to drain. Preserve `relay-state.json` with its matching encryption key, the TLS identity and the [power journal](power.md). Protect the backup like a credential. The state file contains device records, pins and encrypted credentials. Losing the encryption key prevents recovery.

If startup reports a damaged snapshot or key, preserve the damaged directory for investigation. Restore a matching snapshot and key from backup before restarting. Verify the certificate and inspect the real device state before repeating a recent action. Clients need fresh session tickets after restart.
