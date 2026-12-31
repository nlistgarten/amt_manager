<p align="center"><img src="docs/images/mark.svg" width="78" alt=""></p>
<h1 align="center">AMT Manager</h1>
<p align="center">Find Intel AMT machines, check their power state and open a remote console from your own network.</p>
<p align="center">
  <a href="docs/index.md"><strong>Handbook</strong></a> &nbsp;·&nbsp;
  <a href="docs/homelab.md">First device</a> &nbsp;·&nbsp;
  <a href="docs/relay.md">Relay setup</a> &nbsp;·&nbsp;
  <a href="docs/roadmap.md">Roadmap</a>
</p>

![AMT Manager inventory with six sample machines](docs/images/inventory.png)

**New to AMT?** Intel® Active Management Technology (AMT) lets you manage a PC remotely even when its operating system won’t start. It’s one feature of select Intel vPro® business PCs. [Learn how AMT fits into vPro and what to look for on your machine](docs/index.md#how-amt-fits-into-vpro).

## Try it without a device

From a checkout with [Flutter, Rust and the platform tools](docs/build.md) installed, run the offline demo on macOS.

```sh
flutter pub get
flutter run -d macos -t lib/demo.dart
```

Open **Atlas → KVM → Start KVM**. Turn on **Keyboard** and **Mouse**, type a note, then open Terminal and run `cat notes.txt`. The [simulated desktop](docs/demo.md) runs in memory. It never scans your network or sends a power command.

## Feature support matrix

Implementation reflects code and local tests. Hardware qualification is separate: **simulated** means loopback simulator or synthetic peers only, **untested** means no authorized physical-controller result has been recorded, and **hardware pass** or **hardware failure** requires a dated report from the [firmware qualification test sheet](docs/firmware-qualification.md). No physical firmware is hardware-verified yet. Simulator evidence is in the [simulator guide](docs/simulator.md) and [issue #5](https://github.com/nlistgarten/amt_manager/issues/5); KVM hardware results are tracked in [issue #9](https://github.com/nlistgarten/amt_manager/issues/9).

| Feature | Implementation | Firmware qualification | Notes |
| --- | --- | --- | --- |
| SSDP / RMCP+ discovery | Implemented | Untested | Native desktop and relay `/api/discover`. Uses RMCP UDP 623 and SSDP multicast to 239.255.255.250:1900. Scan only networks you administer and restrict multicast egress. |
| Manual device add and duplicate handling | Implemented | Untested | Add by address on HTTPS 16993, keep TLS enabled. Entries persist across scans and share credentials and pins with the same host. Plaintext HTTP 16992 stays blocked unless deliberately enabled in an isolated lab. |
| WS-MAN Digest authentication | Implemented | Simulated | Get, Enumerate, Pull and RequestState. Handles MD5, MD5-sess, SHA-256, qop auth, legacy responses and nonce/opaque fields. Per-firmware compatibility is untested. |
| Identity, capability, inventory and event reads | Implemented (read-only) | Simulated | Reports management profile, firmware, KVM/SOL/IDER state, hardware and device events. Works with direct or relay access. Unreadable settings differ from unsupported ones. |
| TLS certificate pinning and certificate UI | Implemented | Simulated | Requires a verified SHA-256 leaf pin; mismatch is refused. Supports trust-on-first-use, unpin and a separate relay pin. Firmware certificate enrollment and recovery are untested. |
| Credential storage | Implemented | Not firmware-specific | AES-256-GCM fields with the OS keychain. Local tests and installation drills only; see [clean-install checks](https://github.com/nlistgarten/amt_manager/issues/18). |
| Power management | Implemented | Simulated | Journaled `AMT_PowerService` requests for On, GracefulShutdown, ForceRestart and ForceOff. Sleep, Hibernate and NMI are accepted by the core service but have no UI control. Disruptive tests require expendable hardware and explicit permission; read the [recovery guide](docs/power.md). |
| Serial-over-LAN (SOL) | Experimental | Simulated | Direct or relay session over pinned CIRA TLS port 16995. Uses the baud rate configured on the device; reconnect does not replay input. Requires SOL configured and the redirection listener enabled. |
| KVM | Experimental | Simulated | Direct and relay sessions share the same pinned CIRA/RFB contract on TLS port 16995. Direct sessions render RFB frames in the app; the relay decodes RFB and sends documented RGBA snapshots over WSS. Keyboard and pointer input use RFB events. Requires Intel AMT, not Standard Manageability, and enabled redirection. Track hardware results in [#9](https://github.com/nlistgarten/amt_manager/issues/9). |
| IDER virtual media | Experimental | Simulated | Attach and detach an ISO through relay `/api/ider/start` and `/api/ider/stop`, or the native core on desktop. Accepts a local path shared with the device or a remote URL. Requires IDER enabled; verify the target sees and releases the media. |
| Scripting / MeshCommander scripts | Not implemented | Not firmware-specific | No script runner. See the [script preview](docs/script-preview.md) for the limited supported subset. |

## Building

For real devices, [check your management network](docs/homelab.md) first. The regular app starts discovery on launch. Run `flutter run -d macos -t lib/main.dart` or see [other platforms](docs/build.md).

**Experimental** · Console input, virtual media and power changes still need [hardware validation](https://github.com/nlistgarten/amt_manager/issues/16). Check the [recovery guide](docs/power.md) before repeating a command.

[Run the simulator](docs/simulator.md) · [Test a change](docs/testing.md) · [Contribute](docs/testing.md#submit-a-change) · [Release process](docs/releases.md)

---

AMT Manager is an independent project. Intel does not sponsor or endorse it. Intel and Intel vPro are trademarks of Intel Corporation or its subsidiaries. All other trademarks belong to their respective owners.
