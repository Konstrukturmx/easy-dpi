# easy-dpi

A targeted DPI bypass for Windows 10/11 x64. It changes **only the connections it is aimed at**, a built-in list of target domains plus any you add, and leaves every other connection alone. It is built on WinDivert 2.2 with an egui window and a tray icon.

It is a single file: `easy-dpi.exe`. WinDivert is linked into it, and `WinDivert64.sys` is embedded and written next to the exe the first time the engine starts.

## Download

Get `easy-dpi-1.0.0-win-x64.zip` from the [v1.0 release](https://github.com/Konstrukturmx/easy-dpi/releases/tag/v1.0). The release lists the SHA-256 of every file (`SHA256SUMS.txt`).

- **VirusTotal report for `easy-dpi.exe` v1.0:** [https://www.virustotal.com/gui/file/91b9ee2d2f83c0f64d6fce8206e2b8b12be57725014be022be74120d45475eaa](https://www.virustotal.com/gui/file/91b9ee2d2f83c0f64d6fce8206e2b8b12be57725014be022be74120d45475eaa)
- The exe is not signed with a trusted certificate, so SmartScreen may warn on first run. Some antivirus products flag any WinDivert-based tool by heuristics.

Check a download in PowerShell:

```powershell
Get-FileHash .\easy-dpi-1.0.0-win-x64.zip -Algorithm SHA256
```

## First run

1. **Remove the GoodbyeDPI service if you have it.** Run GoodbyeDPI's `service_remove.cmd` as admin, then reboot. Two WinDivert programs on one PC conflict.
2. Run `easy-dpi.exe` and accept the admin prompt. The first launch opens the window; later launches start in the tray.
3. Press **Start**, then open the app or site you want to reach.

## How it decides what to touch

| Handle | Opened when | Mode | What the driver hands to the app |
|---|---|---|---|
| tls | always | divert | Outbound :443 ClientHello starts, plus packets that could be the second half of one |
| synack | fake + auto TTL | copy only | SYN-ACKs from :443, to measure hop distance |
| socket | "Target app only" | copy only | TCP connect/close events, to know which process owns each connection |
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

Only the first preset was tested live. If the target stops connecting, try the others in order and watch "Target matched" and the log.

## DNS fix

Some ISPs drop or fake DNS lookups for blocked names on port 53, whichever server you ask. With the DNS fix on, the app answers target lookups itself:

- It forwards each question over its own IPv4 socket to resolvers on ports that aren't filtered. The defaults are `77.88.8.8:1253` (Yandex), then `208.67.222.222:443` (OpenDNS).
- It injects the answer back as if your normal DNS server had replied. This works for IPv4 and IPv6 queries alike.
- If a resolver doesn't answer within 0.8 s, the next one is asked.

The fix has two parts, so it keeps working even where it can't see the queries:

1. **Packet redirect (WinDivert).** Outbound DNS queries for target names are answered by the app. This is the lightest path, but it only works when the app actually *sees* the queries as plain UDP/53 packets.
2. **Hosts-file pin.** The app also resolves the main target names through the unfiltered resolvers and pins them in the Windows `hosts` file, inside a marked block that is rewritten on Start and removed on Stop. The `hosts` file sits in front of every lookup, so this holds even when something else owns DNS: a security suite or VPN that intercepts DNS, DNS sent over IPv6, or a local resolver on loopback. Dynamic per-region media hosts can't be pinned this way.

If an antivirus both hides DNS from the app **and** protects the `hosts` file (Kaspersky does both), neither part can take effect; see **Antivirus** below for the one-setting fix.

## Diagnostics & automatic problem-fixer

The **Diagnostics** section of the window tests whether the target actually gets through right now, and can fix it for you.

- **Test now** runs an end-to-end check and changes nothing. It:
  - resolves the target through the trusted resolvers *and* through the system resolver, so DNS poisoning is caught by the mismatch;
  - opens a real TLS handshake to a target server and to a neutral control site, so a general outage is told apart from target-specific blocking;
  - because the probe sends a real target ClientHello, it can tell whether the engine's own desync fired, which separates "our trick failed" from "something downstream still reset it".
- **Fix the target automatically** runs the test and, if the target is blocked, changes **only easy-dpi's own settings**: it turns the DNS fix on, then tries each preset, restarting and re-testing after each, and stops as soon as the target connects.

It never changes antivirus or firewall settings.

## Antivirus (Kaspersky and others)

An antivirus can keep resetting target connections even while the engine is working, because its own traffic inspection sits between the app and the network. easy-dpi **cannot and does not** change antivirus settings. An antivirus only grants exemptions through its own interface, by design, and automating that would be the same thing malware does to silence an AV.

When the Diagnostics find that the engine's desync is firing but the target is still reset, and an antivirus is running, they say so and show the exact steps to do **in the antivirus's own window**, with an **Open Kaspersky** button that just opens it. The steps are: exclude the easy-dpi folder from traffic scanning, turn off (or exempt the target from) encrypted-connection scanning, and, only to confirm the cause, briefly pause protection and re-test. Self-Defense can stay on. If no preset and no exclusion work, that antivirus and a kernel DPI tool can't coexist on that connection; use Windows Defender or another AV.

### When the antivirus owns DNS

Kaspersky (and some VPNs) intercept DNS *and* protect the Windows `hosts` file. On such a PC the ISP's DNS poisoning stays even though the TLS bypass is working: the target name resolves to a fake address and neither built-in DNS fix can take effect (the packet redirect never sees the query; the hosts pin is refused with *Access denied*). The Diagnostics detect this and report **"Kaspersky is blocking the DNS fix"**. There are two fixes, and the first doesn't touch the antivirus:

- **Windows Encrypted DNS (recommended).** Settings → Network & internet → your adapter → DNS server assignment → Edit → Manual → IPv4 On, Preferred DNS `1.1.1.1`, DNS over HTTPS **On**; IPv6 On, Preferred DNS `2606:4700:4700::1111`, DNS over HTTPS **On**. Lookups then go out encrypted over HTTPS, which the ISP can't fake.
- **Or** add easy-dpi and the target app to Kaspersky's exclusions and turn off its DNS / encrypted-connection interference, or switch Kaspersky's own Secure DNS to a clean resolver.

## Startup and tray

- **Run at Windows startup** creates the Task Scheduler task `easy-dpi`. It runs at your logon with highest privileges, so there's no UAC prompt.
  - The task has no 72-hour time limit, runs on battery, and uses normal priority.
  - Unticking the option deletes the task.
  - If you move the exe, untick and tick it again so the task points at the new path.
- **Starting state:** the app starts in the tray with the engine **already running**, at logon or when you launch it by hand. To turn that off, untick "Start the engine automatically when easy-dpi launches"; the engine then comes back in whatever state it was in when you quit.
- **Tray icon:**
  - Left-click opens the window; the right-click menu has Open, Start/Stop and Quit.
  - Closing the window hides it, and the window and its GPU context are destroyed. **Quit** exits.
- **A second launch** doesn't start another engine; it opens the running instance's window.
- **Launch the target app** starts the target desktop app after the engine is up, unless it already runs. The path field overrides the default install path.
  - The app is started **unelevated**, with Explorer's token, even though easy-dpi runs as admin.

Settings are stored in `%APPDATA%\easy-dpi\config\config.toml`. Each launch rewrites the log at `%APPDATA%\easy-dpi\config\easy-dpi.log`; turn on "Verbose log" for one line per target connection plus a stats line every 10 s.

Command-line options:

| Option | Effect |
|---|---|
| `--show` | Open the window at launch |
| `--minimized` | Never open the window at launch (used by the startup task) |
| `--start` | Start the engine at launch |
| `--exit-after N` | Quit by itself after N seconds (for unattended tests) |
| `--self-test` | Run the diagnosis once, log the verdict and findings, then quit |
| `--auto-fix` | Run the automatic problem-fixer once (changes own settings), then quit |

## Measured on a real connection (Türk Telekom, Windows 11, 25 Nov 2026)

| | Result |
|---|---|
| Target blocked without the app | DNS for target names dropped on port 53; TLS reset by host name |
| Target desktop app with the app | Updater passed and logged in; 0 hold timeouts, 0 DNS failures, 0 errors |
| CPU, tray only, idle | 0.000% over 10 s |
| CPU under load | at most 0.26 ms per non-target HTTPS handshake (60 handshakes: one 15.6 ms timer tick) |
| RAM | 13.6 MB working set, 3.0 MB private (window closed) |
| Non-target TLS handshake time | median 0.133 s with the app vs 0.134 s without |
| Target DNS lookup through the app | 0.11–0.16 s |

## Build

```powershell
cargo test --lib
.\release.ps1            # build, sign with a self-signed test cert, zip into dist\
.\release.ps1 -PfxPath C:\path\cert.pfx   # sign with your own certificate
.\release.ps1 -SkipSign
```

- **Needs:** Rust (MSVC toolchain) and the Windows 10/11 SDK (`rc.exe` for the icon and manifest, `signtool.exe` for signing).
- **Self-signed signing:** the script creates `CN=easy-dpi test signing` in `Cert:\CurrentUser\My` once and timestamps via DigiCert. A self-signed certificate does **not** remove SmartScreen or antivirus warnings; only a trusted CA certificate does, ideally EV.
- **Icon:** a placeholder drawn in `src/icon.rs`. Drop your own `assets/app.ico` in to replace the exe icon. The window and tray icons come from `src/icon.rs`.

## Tests

`cargo test --lib` runs without admin rights or the driver. It covers:

- WinDivert's own filter compiler accepting every filter.
- WinDivert's filter evaluator showing what the handshake filter does and doesn't take.
- SNI parsing, holding and releasing two-packet handshakes, and packet building.
- DNS parsing, the process-name rules, the startup task XML, launcher command lines, extracting the driver file, and the config.

Hot-path timings: `cargo run --release --example hotpath`.

## Licence

easy-dpi is licensed under the [MIT License](LICENSE). It includes WinDivert, which stays under LGPL-3.0; see `licenses/`.
