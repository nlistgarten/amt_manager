# Read AMT data without hardware

Use [Scott Baker’s amtsim](https://github.com/scottmbaker/amtsim) as a
disposable device. The project focuses on CIRA and client control mode.
Its local WS-MAN listener also answers the reads below without activation,
a relay or an MPS server.

Start a fresh instance in a temporary directory with Git and Go 1.25.5
or newer. Keep it on loopback. The fixture uses HTTP and a public test
login. Never give it real credentials or expose it on your LAN.

```sh
cd "$(mktemp -d)"
git clone https://github.com/scottmbaker/amtsim.git
cd amtsim
git checkout --detach 2f57273f68353dd226826c78d759284db883a69a
go run ./cmd/amtsim -listen 127.0.0.1:26992
```

Wait for the listener. The message about the device being unprovisioned
is expected. In another terminal at the AMT Manager repository root, run

```sh
AMTSIM_TEST_PASSWORD=password cargo test --locked --manifest-path rust-core/Cargo.toml --test amtsim -- --ignored
```

The test uses the Rust client and the same connection probe as the Flutter
bridge. It checks Digest, Get, Enumerate and Pull against the simulator's
host name, power state, MAC address and firmware. A fresh instance reports
power state 2 and firmware 14.0.45. Stop the simulator with Ctrl+C.

This test sends no power commands. The simulator implements
`CIM_PowerManagementService/RequestPowerStateChange` while the app sends
`AMT_PowerService/RequestState`. An HTTP success alone cannot confirm a
power operation. Test actual power changes, discovery, TLS pinning, KVM,
serial and virtual media separately with authorized hardware.

## Relay lifecycle on loopback

Run `cargo test --locked --manifest-path relay-server/Cargo.toml` from the
repository root. CI runs this before building the Linux relay. No simulator
process, subnet, relay token, keychain or AMT machine is needed.

The API fixture runs the real router over HTTP on an ephemeral loopback port.
It substitutes discovery results and a synthetic Digest/SOAP peer, including
the app's power and virtual media requests. The redirection peer negotiates
CIRA over pinned TLS; for KVM it speaks RFB 3.8 through `ServerInit` and a
framebuffer update to verify the relay's decoded frame and input path, while
serial exchanges test bytes. These checks cover wire formats, ticket use and
teardown. They cannot establish whether firmware accepts a command, displays
video or mounts media.

On Unix a separate test launches the TLS binary with background discovery off,
uses SIGTERM, restarts it and checks that malformed state prevents startup.
The relay stops accepting connections, cancels bridges and discovery, allows
up to ten seconds for HTTP requests to drain and flushes an atomic snapshot.
KVM and serial grants are memory-only. Devices, pins and encrypted credentials
survive. If startup reports a damaged snapshot or key, preserve the directory
and restore a matching relay-state.json and relay.key (or RELAY_CRYPTO_KEY)
from backup. Never generate a replacement key to unlock existing data.

## Certificate and stream regression checks

The TLS fixture generates a short-lived local identity per run. The direct
WS-MAN API and the relay proxy reject missing or changed pins. KVM and SOL
share the same pinned TLS client configuration on both paths. The fixture
rejects an unrelated leaf, checks the saved pin is unchanged, then simulates
an operator verifying and approving the new fingerprint before reconnecting.
The client-side confirmation and resource disposal checks are in the Flutter
suite. Never approve a replacement based only on what a remote peer presents.

Run `cargo test --locked --manifest-path rust-core/Cargo.toml` for the direct
SOL pump, including partial and coalesced messages, keepalive, cancellation
and device loss, plus the shared CIRA/RFB adapter. The relay suite covers
repeated full KVM RFB and SOL negotiations, decoded RGBA relay frames and
fresh WebSocket grants. Firmware-specific timing, keyboard layouts, video
encoding, consent prompts and device certificate renewal still need a lab host.
