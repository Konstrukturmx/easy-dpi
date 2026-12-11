<div align="center">

# easy-dpi

**A DPI bypass for Discord on Windows that changes only Discord's connections.**
One signed exe and no installer: every other connection on your PC is left exactly as it is.

[![Latest release](https://img.shields.io/github/v/release/Konstrukturmx/easy-dpi?label=release&color=2ea44f)](https://github.com/Konstrukturmx/easy-dpi/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Konstrukturmx/easy-dpi/total?color=blue)](https://github.com/Konstrukturmx/easy-dpi/releases)
![Windows 10/11 x64](https://img.shields.io/badge/Windows-10%20%7C%2011%20x64-0078D6?logo=windows)
![Rust](https://img.shields.io/badge/Rust-2024-orange?logo=rust)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

[**⬇ Download easy-dpi.exe**](https://github.com/Konstrukturmx/easy-dpi/releases/latest/download/easy-dpi.exe) · [Changelog](CHANGELOG.md) · [All releases](https://github.com/Konstrukturmx/easy-dpi/releases)

<img src="docs/images/main.png" alt="easy-dpi running, with the diagnostics showing every Discord endpoint reachable" width="520">

</div>

## Highlights

| | |
|---|---|
| 🎯 **Discord only** | Only handshakes to Discord's host names (plus any you add) are changed. Everything else is passed through byte-for-byte, and "Target app only" can limit it further to the Discord process. |
| 📦 **One standalone file** | `easy-dpi.exe` contains WinDivert, its driver and the C runtime. There's no installer, no Visual C++ Redistributable and no .NET. |
| 🔄 **Updates itself** | New versions install automatically from GitHub releases, but only if they're signed by the pinned certificate, newer, and the expected size. |
| 🩺 **Diagnoses and fixes** | Each Discord endpoint gets a verdict (DNS poisoned, DPI reset, fake alert, blackhole, IP block), and the automatic fixer tries the presets that suit the block. |
| 🔒 **Encrypted DNS in one click** | Cloudflare `1.1.1.1` with DNS over HTTPS for IPv4 and IPv6, plus a one-click Restore. |
| 🧭 **Finds Discord itself** | Stable, PTB, Canary and Development are found even though their folder changes with every Discord update. |
| 🛡️ **Warns about conflicts** | VPNs, other apps using Discord's domains, and antivirus traffic scanning are detected and explained. |
| 🪶 **Light** | Almost no CPU while idle in the tray (about 0.04% measured) and no measurable delay for other connections. |

## Screenshots

<table>
  <tr>
    <td align="center" width="50%"><img src="docs/images/settings.png" alt="Engine settings: traffic scope, TLS desync and DNS fix" width="380"><br><sub><b>Engine settings</b>: what is changed and how</sub></td>
    <td align="center" width="50%"><img src="docs/images/windows-dns.png" alt="The Windows DNS section: one-click Cloudflare DNS over HTTPS, with Restore" width="380"><br><sub><b>Windows DNS</b>: one-click Cloudflare DNS over HTTPS</sub></td>
  </tr>
</table>

## Requirements

| | |
|---|---|
| **Operating system** | Windows 10 or Windows 11, **64-bit (x64)**. ARM64 and 32-bit Windows are not supported. |
| **Rights** | Administrator, because the WinDivert driver needs it. With **Run at Windows startup** there's no UAC prompt at logon. |
| **Runtime** | Nothing extra: no Visual C++ Redistributable, .NET or installer. |
| **Windows DNS button** | Windows 11 (build 22000 or newer); on Windows 10 it changes nothing and says so. |
| **Discord** | The desktop app (Stable, PTB, Canary or Development). It's only needed for detection and **Launch now**. |
| **Conflicts** | Don't run another WinDivert tool at the same time (GoodbyeDPI, zapret and similar). A full-tunnel VPN makes easy-dpi unnecessary. |
| **Network (optional)** | Access to `github.com` for update checks. |

Building from source needs Rust 1.85 or newer (MSVC toolchain), the Visual Studio Build Tools (C compiler for WinDivert) and the Windows 10/11 SDK (`rc.exe`, `signtool.exe`). See [Build](#build).

## Quick start

1. **Remove the GoodbyeDPI service if you have it.** Run GoodbyeDPI's `service_remove.cmd` as admin, then reboot. Two WinDivert programs on one PC conflict.
2. Download [`easy-dpi.exe`](https://github.com/Konstrukturmx/easy-dpi/releases/latest/download/easy-dpi.exe), run it and accept the admin prompt. The first launch opens the window; later launches start in the tray.
3. Press **Start**, then open Discord, or use **Target app → Launch now**.
4. If Discord still doesn't connect, press **Fix the target automatically** in **Diagnostics**.

### Verify your download

Every release lists the SHA-256 of each file in `SHA256SUMS.txt`, and the exe is Authenticode-signed:

```powershell
Get-FileHash .\easy-dpi.exe -Algorithm SHA256
(Get-AuthenticodeSignature .\easy-dpi.exe).SignerCertificate.Thumbprint   # 0ED8071EB74B16FA6EEC1EE58917F043219DF7EB
```

The certificate (`CN=discord-dpi test signing`) is the project's own self-signed one. It proves the file is unmodified and is what the updater checks, but it is not a trusted CA certificate, so SmartScreen may still warn on first run. Some antivirus products flag any WinDivert-based tool by heuristics. VirusTotal report for v1.1.2 (`easy-dpi.exe`, scanned 11 Dec 2026): [0 / 68 detections](https://www.virustotal.com/gui/file/0142221bb1eab9c9b1fa1cb9206e98e3ce4442c64953aa0f96929e1970b555bc).

## Presets

The preset picker at the top of the window sets the TLS desync technique only. The DNS fix, resolvers, "Target app only", the IP fallback and extra domains keep your choices. Editing any desync option by hand shows the preset as **Custom**, and "Use recommended" switches back.

| Preset | What it sends before the real handshake | Real handshake | When to use |
|---|---|---|---|
| **Recommended (tested)**, the default | Fake with low TTL (auto from hop count, fallback 5) | Split after 2 bytes, second part first | Worked on Türk Telekom (like GoodbyeDPI `-5`) |
| Fake with bad checksum | Fake with a broken TCP checksum | Split after 2 bytes, reversed | If low-TTL fakes stop working or your route changes (like `-7`) |
| Fake with old SEQ + bad checksum | Two fakes: out-of-window SEQ, broken checksum | Split after 2 bytes, reversed | GoodbyeDPI's own default (`-9`) |
| Split inside host name | Fake with low TTL | Split in the middle of the host name | DPI that reassembles the first bytes but not the whole name |
| Split only (lightest) | Nothing | Split after 2 bytes, reversed | Simple DPI; fewest extra packets |
| Aggressive | Low-TTL, bad-checksum and old-SEQ fakes, each sent twice | Split inside the host name, reversed | Stubborn DPI; most extra packets |

Only the first preset was tested live. If the target stops connecting, try the others in order and watch "Target matched" and the log, or let the automatic fixer do it.

## Updates

easy-dpi checks [GitHub releases](https://github.com/Konstrukturmx/easy-dpi/releases) 45 s after launch and then every 6 hours. A newer version is installed automatically, which briefly drops Discord's connections while the app restarts. Untick **Updates → Install new versions automatically** to turn that off; **Check now** then only downloads and verifies, and **Install now** installs.

An update is installed only if all of these hold:

- it comes over HTTPS from this repository's release downloads;
- its version is newer than the running one, never a downgrade or a pre-release;
- its size matches the release;
- its signature is intact and signed by the pinned certificate thumbprint `0ED8071EB74B16FA6EEC1EE58917F043219DF7EB`.

The previous exe is kept as `easy-dpi.exe.old` for a manual rollback. A release whose exe turns out older than its tag is not retried. Version 1.0 has no updater, so update from 1.0 to 1.1.0 by replacing the exe once. Your settings are kept.

## Windows DNS button (Cloudflare encrypted DNS)

**Windows DNS → Use Cloudflare encrypted DNS…** switches the active network adapter to the setup that defeats ISP DNS poisoning without touching the antivirus:

- IPv4 DNS `1.1.1.1` and `1.0.0.1`, and IPv6 DNS `2606:4700:4700::1111` and `2606:4700:4700::1001`.
- DNS over HTTPS **On (automatic template)** for all four servers, the same values Windows Settings writes.

It only runs when you click it and confirm, never from the automatic fixer. Your previous DNS settings are saved to `dns-backup.json` first, and **Restore previous DNS** puts exactly those back.

## Documentation

<details>
<summary><b>How it decides what to touch</b></summary>

| Handle | Opened when | Mode | What the driver hands to the app |
|---|---|---|---|
| tls | always | divert | Outbound :443 ClientHello starts, plus packets that could be the second half of one |
| synack | fake + auto TTL | copy only | SYN-ACKs from :443, to measure hop distance |
| socket | always (required only for "Target app only") | copy only | TCP connect/close events to :443, to know which process owns each connection. Feeds "Target app only", the isolation audit and endpoint discovery; it never holds or changes anything |
| dns-seen | IP fallback | copy only | DNS replies |
| dns-fix | DNS fix | divert | Outbound UDP/53 queries (not the app's own resolver socket) |

- **Name-only by default.** A handshake is changed only when its host name is on the target list.
- **Large handshakes are held, not guessed.** Modern post-quantum handshakes are bigger than one packet, so the name can be in the second packet. The first packet is then held, for at most 60 ms, until the second one arrives and the name is readable.
  - If the second packet never comes, the first is sent on unchanged and "hold timeouts" goes up.
- **Strict on uncertainty:**
  - Every diverted non-target packet is sent back byte-for-byte.
  - In "Target app only" mode, a connection whose process isn't known counts as *not* a target.
- **Off by default:** the "Match by IP" fallback, and flushing the system DNS cache on Start.
- **On by default: the DNS fix**, because the tested connection needed it. While it's on, **every** DNS query passes through the app; non-target ones go out unchanged. Untick it if you use Windows' encrypted DNS.

**Known cost of the second-half catch.** The tls filter also takes small or end-of-write outbound :443 packets that don't start with a TLS record header. In practice that's the last segment of large TLS records during uploads.

- Those packets are sent back immediately and unchanged; the "Other packets passed" counter shows how many.
- Each one makes a user-space round trip, about 10–30 µs, so a fast upload can see slight reordering of that one packet.

</details>

<details>
<summary><b>DNS fix</b></summary>

Some ISPs drop or fake DNS lookups for blocked names on port 53, whichever server you ask. With the DNS fix on, the app answers target lookups itself:

- It forwards each question over its own IPv4 socket to resolvers on ports that aren't filtered. The defaults are `77.88.8.8:1253` (Yandex), then `208.67.222.222:443` (OpenDNS).
- It injects the answer back as if your normal DNS server had replied. This works for IPv4 and IPv6 queries alike.
- If a resolver doesn't answer within 0.8 s, the next one is asked.

The fix has two parts, so it keeps working even where it can't see the queries:

1. **Packet redirect (WinDivert).** Outbound DNS queries for target names are answered by the app. This is the lightest path, but it only works when the app actually *sees* the queries as plain UDP/53 packets.
2. **Hosts-file pin.** The app also resolves the main target names through the unfiltered resolvers and pins them in the Windows `hosts` file, inside a marked block that is written on Start, updated only when an address changes, and removed on Stop. The `hosts` file sits in front of every lookup, so this holds even when something else owns DNS: a security suite or VPN that intercepts DNS, DNS sent over IPv6, or a local resolver on loopback. Dynamic per-region media hosts can't be pinned this way.

If an antivirus both hides DNS from the app **and** protects the `hosts` file (Kaspersky does both), neither part can take effect; use the **Windows DNS button** or see **Antivirus** below.

</details>

<details>
<summary><b>Diagnostics and the automatic problem-fixer</b></summary>

The **Diagnostics** section of the window tests whether the target actually gets through right now, and can fix it for you.

- **Test now** runs an end-to-end check and changes nothing. It:
  - resolves the target through the trusted resolvers *and* through the system resolver, so DNS poisoning is caught by the mismatch;
  - opens a real TLS handshake to a target server and to a neutral control site, so a general outage is told apart from target-specific blocking;
  - because the probe sends a real target ClientHello, it can tell whether the engine's own desync fired, which separates "our trick failed" from "something downstream still reset it".
- **Fix the target automatically** runs the test and, if the target is blocked, changes **only easy-dpi's own settings**: it turns the DNS fix on, then tries each preset, restarting and re-testing every endpoint after each, and stops as soon as all of them connect. Otherwise it keeps the settings that reach the most endpoints, or your previous ones if nothing was better; with no internet at all it changes nothing.

It never changes antivirus or firewall settings.

The diagnosis also reports:

- **Per-endpoint block type.** `discord.com`, `gateway.discord.gg`, `cdn.discordapp.com`, `media.discordapp.net` and `updates.discord.com` are probed in parallel. Each gets a verdict: reachable, DNS poisoned, handshake reset by DPI, fake TLS alert injected, handshake silently dropped (blackhole), IP blocked, or can't be resolved.
  - The auto-fixer tries the presets that suit the most common block type first. For example, checksum and SEQ fakes go first against DPI that silently drops handshakes.
  - An IP block is reported as something no DPI trick can fix.
- **VPN.** A full-tunnel VPN, a split-tunnel VPN, or an idle VPN app is detected from the adapters, the route to the internet and the running programs. While a VPN carries your traffic, easy-dpi isn't needed and may disturb it.
- **Isolation audit.** The audit checks that only Discord traffic is changed. It flags:
  - extra target domains outside Discord;
  - connections matched by IP without a host name;
  - Discord connections that came from other programs, such as a browser tab, with the "Target app only" switch to exclude them.
- **Endpoint discovery.** Every Discord host name seen is remembered, most recent first, up to 256. Examples are voice servers like `frankfurt1234.discord.media`.
  - The 48 most recent are pinned by the hosts-file DNS fix too, because the hosts file has no wildcards.
  - Host names the Discord app uses outside Discord's domains are listed under "Other hosts the Discord app uses". They are only changed if you click **Add**.

</details>

<details>
<summary><b>Target app detection</b></summary>

The Discord install is found automatically: Stable, PTB, Canary and Development under `%LOCALAPPDATA%`.

- Launching goes through Squirrel's `Update.exe --processStart`, which always starts the newest version.
- Without `Update.exe`, the newest `app-x.y.z` folder that contains the exe is used. Versions are compared numerically, so `1.0.10000` is newer than `1.0.9999`.
- A saved path into an old `app-x.y.z` folder, which Discord deletes on update, is re-pointed at the newest version automatically.
- **Target app (detected)** shows what was found, with **Launch now**.

</details>

<details>
<summary><b>Antivirus (Kaspersky and others)</b></summary>

An antivirus can keep resetting target connections even while the engine is working, because its own traffic inspection sits between the app and the network. easy-dpi **cannot and does not** change antivirus settings. An antivirus only grants exemptions through its own interface, by design, and automating that would be the same thing malware does to silence an AV.

When the Diagnostics find that the engine's desync is firing but the target is still reset, and an antivirus is running, they say so and show the exact steps to do **in the antivirus's own window**, with an **Open Kaspersky** button that just opens it. The steps are: exclude the easy-dpi folder from traffic scanning, turn off (or exempt the target from) encrypted-connection scanning, and, only to confirm the cause, briefly pause protection and re-test. Self-Defense can stay on. If no preset and no exclusion work, that antivirus and a kernel DPI tool can't coexist on that connection; use Windows Defender or another AV.

**When the antivirus owns DNS.** Kaspersky (and some VPNs) intercept DNS *and* protect the Windows `hosts` file. On such a PC the ISP's DNS poisoning stays even though the TLS bypass is working: the target name resolves to a fake address and neither built-in DNS fix can take effect (the packet redirect never sees the query; the hosts pin is refused with *Access denied*). The Diagnostics detect this and report **"Kaspersky is blocking the DNS fix"**. There are two fixes, and the first doesn't touch the antivirus:

- **Windows encrypted DNS (recommended).** Use the **Windows DNS** button, or by hand: Settings → Network & internet → your adapter → DNS server assignment → Edit → Manual → IPv4 On, Preferred DNS `1.1.1.1`, DNS over HTTPS **On**; IPv6 On, Preferred DNS `2606:4700:4700::1111`, DNS over HTTPS **On**. Lookups then go out encrypted over HTTPS, which the ISP can't fake.
- **Or** add easy-dpi and the target app to Kaspersky's exclusions and turn off its DNS / encrypted-connection interference, or switch Kaspersky's own Secure DNS to a clean resolver.

</details>

<details>
<summary><b>Startup, tray and command line</b></summary>

- **Run at Windows startup** copies easy-dpi (unless a signed copy is already there) to `C:\Program Files\easy-dpi` and creates the Task Scheduler task `easy-dpi`, which runs that copy at your logon with highest privileges, so there's no UAC prompt. The copy is needed because an exe in an ordinary folder could be replaced by another program. It must be signed. If your antivirus has an exception for easy-dpi, add this path too.
  - The task has no 72-hour time limit, runs on battery, and uses normal priority.
  - Unticking the option deletes the task and the copy. If you untick it from the copy itself, the unused copy stays; delete the folder by hand.
  - The copy updates itself like any other. To replace it by hand, untick and tick the option from the new exe.
- **Starting state:** the app starts in the tray with the engine **already running**, at logon or when you launch it by hand. To turn that off, untick "Start the engine automatically when easy-dpi launches"; the engine then comes back in whatever state it was in when you quit.
- **Tray icon:**
  - Left-click opens the window; the right-click menu has Open, Start/Stop and Quit.
  - Closing the window hides it, and the window and its GPU context are destroyed. **Quit** exits.
- **A second launch** doesn't start another engine; it opens the running instance's window.
- **Launch the target app** starts the target desktop app after the engine is up, unless it already runs. The path field overrides the default install path.
  - The app is started **unelevated**, with Explorer's token, even though easy-dpi runs as admin.

Settings are stored in `%APPDATA%\easy-dpi\config\config.toml`. Each launch rewrites the log at `%APPDATA%\easy-dpi\config\easy-dpi.log`; turn on "Verbose log" for one line per target connection plus a stats line every 10 s.

| Option | Effect |
|---|---|
| `--show` | Open the window at launch |
| `--minimized` | Never open the window at launch (used by the startup task) |
| `--start` | Start the engine at launch |
| `--exit-after N` | Quit by itself after N seconds (for unattended tests) |
| `--self-test` | Run the diagnosis once, log the verdict, every endpoint and the findings, then quit |
| `--auto-fix` | Run the automatic problem-fixer once (changes own settings), then quit |
| `--check-update` | Check GitHub, download and verify a newer release without installing it, then quit |
| `--verify-startup` | Create, check and delete the startup task (restoring its previous state), then quit |
| `--after-update` | Used by the updater: wait for the previous version to exit before starting |

When Windows shuts down, restarts or signs out, the hosts-file DNS pins are removed. If a crash leaves any behind, the next launch removes them.

</details>

<details>
<summary><b>Measured on a real connection (Türk Telekom, Windows 11)</b></summary>

| | Result |
|---|---|
| Target blocked without the app | DNS for target names dropped on port 53; TLS reset by host name |
| Target desktop app with the app | Updater passed and logged in; 0 hold timeouts, 0 DNS failures, 0 errors |
| CPU, engine running, everyday use | about 0.035% of one core over 400 s |
| CPU under load | at most 0.26 ms per non-target HTTPS handshake (60 handshakes: one 15.6 ms timer tick) |
| Non-target TLS handshake time | median 0.133 s with the app vs 0.134 s without |
| Target DNS lookup through the app | 0.11–0.16 s |

</details>

## Build

```powershell
cargo test --lib
.\release.ps1            # tests, clippy, build, sign with the pinned certificate, package into dist\
.\release.ps1 -PfxPath C:\path\cert.pfx   # sign with your own certificate (must be pinned in src\updater.rs)
.\release.ps1 -SkipSign
```

- **Needs:** see [Requirements](#requirements).
- **Standalone exe:** `.cargo/config.toml` links the C runtime statically (`+crt-static`). `vendor/windivert-sys` is a local copy of `windivert-sys` 0.11.0-beta.2 whose only change makes the static WinDivert library use the C runtime's `memcpy`/`memset` (see `licenses/WINDIVERT-MODIFICATIONS.txt`).
- **Outputs in `dist\`:** `easy-dpi.exe` (the auto-update asset), `easy-dpi-<ver>-win-x64.zip`, `easy-dpi-<ver>-source.zip`, and `SHA256SUMS.txt`.
- **Publishing a release:**
  1. Bump `version` in `Cargo.toml`, add a section to `CHANGELOG.md`, and commit.
  2. Run `release.ps1`.
  3. Create a GitHub release whose tag is that version (`v1.1.2`), with the notes from `docs/release-notes/`.
  4. Upload the four files from `dist\`. The exe asset must be named `easy-dpi.exe`.
- **Signing:** the script signs with `CN=discord-dpi test signing` from `Cert:\CurrentUser\My` and timestamps via DigiCert. It refuses to finish unless the signer's thumbprint is in `PINNED_SIGNERS` in `src\updater.rs`, because installed copies would reject the update otherwise. To switch certificates, ship one release that pins both the old and the new thumbprint, signed with the old one.
- A self-signed certificate does **not** remove SmartScreen or antivirus warnings; only a trusted CA certificate does, ideally EV.
- **Icon:** a placeholder drawn in `src/icon.rs`. Drop your own `assets/app.ico` in to replace the exe icon. The window and tray icons come from `src/icon.rs`.

## Tests

`cargo test --lib` runs without admin rights or the driver. It covers:

- WinDivert's own filter compiler accepting every filter.
- WinDivert's filter evaluator showing what the handshake filter does and doesn't take.
- SNI parsing, holding and releasing two-packet handshakes, and packet building.
- DNS parsing, including pointer loops and truncated names, the process-name rules, the startup task XML, launcher command lines, extracting the driver file, and the config, including invalid files.
- **Updater:** version parsing and comparison, release selection, and rejecting downgrades, pre-releases, foreign URLs and bad sizes. Also the swap and its rollback, pinned-signer matching, rejecting an unsigned file, and the no-retry guard.
- **Discord detection:** every channel, the newest `app-*` folder chosen numerically, a half-installed update skipped, and a stale saved path healed.
- **Windows DNS button:** the generated scripts for Apply and Restore (static and DHCP), recognising the working setup, and rejecting a tampered backup before any script is built.
- **Diagnostics:** per-endpoint block classification, the dominant block type, preset ordering, VPN adapter and process classification, and the isolation audit.
- **Endpoint discovery and the hosts file:** host-name validation, recency, and bounds. Also an orphan BEGIN marker never deleting user lines, and discovered names never injecting a hosts line.

Hot-path timings: `cargo run --release --example hotpath`.

## Licence

easy-dpi is licensed under the [MIT License](LICENSE). It includes WinDivert, which stays under LGPL-3.0; see `licenses/`.
