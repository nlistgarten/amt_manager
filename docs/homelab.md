# Connect your first device

First, [check that the machine supports AMT](index.md#how-amt-fits-into-vpro). Enable and configure AMT on a management network you administer before connecting. For a trial without network traffic, use the [demo](demo.md).

## Firmware and TLS

AMT Manager uses Transport Layer Security (TLS) to encrypt connections to a device. The app or relay must agree with the device on a TLS version and a set of encryption algorithms (a cipher suite).

[AMT Manager’s TLS library](https://rustls.dev/docs/rustls/index.html) supports TLS 1.2 and 1.3. [Intel documents TLS 1.2 support starting with AMT 12](https://software.intel.com/sites/manageability/AMT_Implementation_and_Reference_Guide/WordDocuments/transportlayersecurity.htm). An older PC can appear in a scan even if it cannot connect over TLS. On AMT 12 or newer, the available cipher suites still depend on the firmware revision.

Before buying a PC for remote KVM, confirm the AMT firmware version and hardware KVM support for the exact configuration. If possible, test both HTTPS management (usually port 16993) and KVM over TLS (usually port 16995). The [in-app consent prompt](console.md#request-local-consent) needs HTTPS even when you use a relay.

If the TLS handshake fails, review the manufacturer’s firmware updates and the device’s TLS settings. Keep TLS and certificate verification enabled.

## Choose a path

The regular app tries to load the Rust core at startup. When available, it can contact devices directly, including serial and KVM over TLS redirection. If loading fails, the app falls back to the [relay](relay.md). A relay needs network access to the controller. On a phone, `localhost` points to the phone itself.

## Add and verify a machine

<img src="images/device.png" width="230" alt="Phone showing the controller address and management actions" align="right">

1. After [building](build.md), run `flutter run -d macos -t lib/main.dart`. Saved devices appear first. Network discovery requires a separate review.
2. Choose **Add device**. Enter a reachable address such as `nuc01.mgmt.home.arpa`. Keep TLS enabled. Check routing and the configured port, typically 16993 for HTTPS.
3. Enter the device credentials. Before you approve the SHA-256 certificate fingerprint, compare it with a value from a separate, trusted source. If it changes, pause and confirm the replacement through your management channel.
4. Open the saved device and verify the target name and address. Check the [management profile and available controls](console.md#why-a-control-is-disabled) above KVM. Coordinate any [power action](power.md) or [console session](console.md) with the operator.

<br clear="right">

In **Device information**, the UUID identifies the controller and the MAC address identifies a network interface. The app keeps these separate from the ID it uses to save a device. If an older entry stored a MAC address in the UUID field, the app shows it as a MAC address.

## Find it again

Look in **Management profile** on a wide screen or below the address on a phone. **KVM disabled** means a setting prevents remote access. **No KVM** means the controller lacks that feature. If the app can’t confirm the profile, it shows **Profile unknown**. [Check access and refresh the result](console.md#why-a-control-is-disabled).

To find reachable controllers with remote video enabled, select **Online**, then **KVM → KVM enabled**. Use **Profile** to narrow the list further. Search applies alongside these filters. Choose **All profiles** or **Any KVM status** to remove one condition, or **Clear filters** to start over.

The match count updates as checks finish. **KVM unknown** includes devices whose KVM state the app couldn’t verify, even if it identified their management profile. Devices still being checked appear in the pending count.

**Online** means the controller responded. **Unverified** includes saved machines outside the most recent scan. Search by name, address, tag, model or firmware. Press **⌘ F** on macOS or **Ctrl F** on Windows and Linux to focus search and select the current query. Clear filters and search to drag a device illustration into a new position in the full inventory.

Removing a manually saved device deletes its saved entry. A future scan can find it again. Removing a discovered device hides that device ID from later scans, including after a restart. You can still add its address manually.

## Check a group

Choose **Check devices** to see saved machines in the current filtered view. The offline demo includes all matching samples. Select up to 32 and review their addresses, ports and transport before choosing **Check selected**. Search by name, address or tag to narrow the list. **Select matches** and **Clear matches** only affect the current search. If the search hides selected devices, **Review selected** clears the search without contacting any devices. Check the full selection before starting. The app skips removed or replaced records, including edits made while a read is running.

Choose **Profile & KVM** to refresh management and console availability or **Hardware & events** to read inventory, boot settings and recent events. Expand a result to see the readings. **Complete** means the check finished. A device can report an unsupported feature or omit a field. **Partial** means some reads failed.

The app checks one machine at a time using existing credential and trust checks. No power or configuration commands are available here. **No KVM** is a verified restriction. **Unknown** may mean an offline controller, missing access or incomplete firmware responses. **Cancel remaining** stops new checks. The check in progress may still finish. **Retry unresolved** checks only partial, unknown or cancelled rows still in the inventory.

In the [offline demo](demo.md), clear the filters and choose **Check devices → Hardware & events → Select all → Check selected**. Four devices return results. Orion and Workshop are offline. Choose **Retry unresolved** to repeat the simulated reads for those two machines. The other four results stay on screen.

![Four completed checks and two unknown results, with an option to retry only those two](images/fleet.png)

## Review discovery

Use **Scan network** only on networks you administer. Review the selected address range and whether discovery runs here or from a relay. The confirmation shows exactly what the client sends. For example, `192.0.2.77/24` becomes `192.0.2.0/24`, and `192.0.2.001 - 192.0.2.009` becomes `192.0.2.1-192.0.2.9`. Cancel if the displayed scope is unexpected. Explicit ranges skip local multicast. The automatic local option includes multicast and the subnet chosen by the operating system. A failed direct scan never switches to a relay.

Update the relay before relying on this boundary. Earlier versions can include multicast for an explicit range, and the relay returns its entire known inventory. Independently enabled [background discovery](relay.md) runs on the relay. The progress panel shows the current step and elapsed time. **Stop scan** cancels the local discovery operation or closes the client connection to the relay. The existing device list stays in place. The relay may still finish work it already received. Wait for cancellation to finish before retrying.

### Scan limits

The app keeps up to 256 unique IPv4 addresses per scan and makes at most 4,096 receive attempts per protocol. A temporary network error counts toward that limit. The app can still accept later replies until the original timeout. It only accepts replies for the selected scope. Multicast announcements must identify their own sender on the standard AMT port for their scheme. Use **Add device** for forwarded ports. Split a large network into smaller reviewed ranges if the list reaches the limit. Discovery never approves a certificate.

## Save a view

<img src="images/views.png" width="218" alt="Media lab is selected and the home icon marks Remote consoles as the launch default" align="right">

1. Set your filters and search text. For example, choose **Intel AMT** and **KVM enabled**.
2. Select **Save view** beside **Devices**, enter a name such as **Remote consoles**, then choose **Save**.
3. Open the view name to switch views or return to **All devices**. After you clear the filters, open **Saved views** to get back to your list.

An asterisk next to a view name means you changed a filter or the search text. Choose **Update view** to keep those changes, **Save as new view** to keep both versions, or reselect the original view to discard the changes. To rename or delete a view, select it and open its menu again.

Views use the current inventory, so newly added machines can appear automatically. The app stores view names, search text and filters locally in its configuration database. Keep sensitive information out of these fields.

<br clear="right">

## Choose a launch view

Select a saved view, open its menu again and choose **Make default**. A home icon marks the view that opens at launch. The checkmark shows which view you’re using now. If the name has an asterisk, update the view or reselect it before making it the default.

Switching views or clearing filters leaves your launch choice alone. Renaming or updating the default keeps it as your launch view. To start with **All devices** again, select the default and choose **Clear default**. Deleting the default has the same effect at the next launch.

## Protect local data

The Flutter app stores device IDs and usernames in plaintext in `amt_credentials.db` in its documents directory. Passwords and certificate PEM fields use AES-256-GCM. The master key uses the OS keychain. Older copies may have a fallback key in the same database. If storage is locked, unlock it before retrying. See [credential recovery](credential-recovery.md) before upgrading. Treat the entire file and backups as credentials. The relay token uses secure storage separately.

The native store uses `amt_secrets.db` in the platform app-data directory, with encrypted fields and a keyring key. `AMT_MANAGER_DB_PATH` overrides the file path. Restrict access to these directories and the [power journal](power.md).
