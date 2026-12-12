# Changelog

All notable changes to easy-dpi. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.1.3] - 2026-12-12

### Fixed

- **A copy that never got an update could stay on its old version.** When 1.1.0 installed an update, it recorded the new version's tag but not which exe it updated. Every other copy on the same PC, for example the startup copy in Program Files, then took that tag as its own and refused the update as "already tried", until the next release. Now the copy that already runs that version claims the tag, so the other copies update normally.

## [1.1.2] - 2026-12-11

### Fixed

- **"The system cannot find the file specified" on Start.** WinDivert registers its driver once, as the Windows service `WinDivert`, pointing at the `WinDivert64.sys` of the first copy that loaded it, and cleans that service up only after a successful start. If that first start failed (for example blocked by an antivirus) and the folder was later removed, for instance by turning **Run at Windows startup** off, every copy of easy-dpi, from any folder, failed to start the driver. easy-dpi now re-points such a stopped service at its own `WinDivert64.sys` before Start and says so in the log. A running service, or one whose file still exists, is left alone.

## [1.1.1] - 2026-12-02

### Security

- **Run at Windows startup** now runs a copy in `C:\Program Files\easy-dpi`, which only administrators can change. Before, the task started the exe from wherever it was, so another program could replace it and get administrator rights at logon. An existing task is moved over on the next launch; turning the option off removes the task, and the copy too unless that copy is what is running. The copy must be signed.
- **Updates** are verified again at install time, in their final place, and locked until the new version has started. If the check fails, the previous exe is put back.
- **DNS pins and the DNS proxy** accept an answer only if its ID, name and (for pins) sender match the question. IDs are random.
- System tools and folders are found through Windows instead of environment variables or the exe's own folder.

### Changed

- **Hosts file:** it is rewritten only when an address really changes. Before, it was rewritten about every 3 minutes, because Discord's DNS rotates its answers. A pinned address is also kept when no resolver answers.
- **DNS pins** are looked up in parallel, so they are ready sooner after Start. `cdn.discord.com`, which doesn't resolve, is no longer pinned.
- **Fix the target automatically** tests every Discord endpoint, not only `discord.com`, and keeps the settings that reach the most of them.
- **Self-test:** the probes now send a large two-packet handshake like Discord's own.
- The exe is about 1.2 MB smaller (full link-time optimisation).

### Fixed

- Settings changed while the automatic fix runs are no longer undone.
- If a handshake or DNS worker ever crashes, its traffic flows normally again instead of stalling until Stop.
- "Reset engine settings" no longer forgets which update was installed last.
- The exe's licence text says MIT, like the project.

## [1.1.0] - 2026-11-27

### Added

- **Automatic updates.** easy-dpi checks GitHub releases 45 s after launch and every 6 hours, and installs a newer version by itself. An update is accepted only over HTTPS from this repository, only if it is newer (never a downgrade or pre-release), only if its size matches, and only if it is signed by the pinned certificate thumbprint. The previous exe is kept as `easy-dpi.exe.old`. The automatic install can be switched off; **Check now** and **Install now** stay available.
- **Discord detection.** Stable, PTB, Canary and Development installs are found under `%LOCALAPPDATA%`, even though the `app-x.y.z` folder changes with every Discord update. The app starts Discord through `Update.exe --processStart`, falls back to the newest `app-*` folder (compared numerically), and repairs a saved path that points at a deleted old version. A **Target app (detected)** section shows what was found, with **Launch now**.
- **Windows DNS button.** One click (with confirmation) switches the active adapter to Cloudflare `1.1.1.1` / `1.0.0.1` and `2606:4700:4700::1111` / `::1001`, with DNS over HTTPS **On (automatic template)**. The previous settings are saved first, and **Restore previous DNS** puts them back.
- **Smarter block detection.** Five Discord endpoints are probed in parallel, and each gets a verdict: reachable, DNS poisoned, reset by DPI, fake TLS alert injected, silently dropped, IP blocked, or can't be resolved. The automatic fixer tries the presets that suit the most common block type first.
- **VPN detection.** The app warns when a full-tunnel VPN, a split-tunnel VPN or an idle VPN app could interfere with the bypass.
- **Isolation audit.** The diagnostics check that only Discord traffic is changed: they flag extra domains outside Discord, connections matched by IP only, and Discord connections made by other programs.
- **Endpoint discovery.** Discord host names seen at runtime (voice servers, media hosts) are remembered, most recent first, up to 256. The 48 newest are pinned by the hosts-file DNS fix. Host names the Discord app uses outside Discord's domains are listed so you can add them.
- **Command-line options:** `--check-update`, `--verify-startup` and `--after-update`.
- The hosts-file DNS pins are removed when Windows shuts down, restarts or signs out.

### Changed

- **Single standalone exe.** The C runtime is now linked in, so `easy-dpi.exe` no longer needs the Visual C++ Redistributable. Only DLLs that ship with Windows are imported, and the WinDivert driver stays embedded.
- **Signed releases.** The exe is Authenticode-signed (`CN=discord-dpi test signing`, thumbprint `0ED8071EB74B16FA6EEC1EE58917F043219DF7EB`) and timestamped.
- The socket tracker is always on, but it only copies packets and never changes them; it's needed for attribution and discovery. A tracker failure is fatal only in "Target app only" mode.
- Packets belonging to easy-dpi's own self-test are attributed to it rather than to "other apps".
- An invalid `config.toml` is kept as `config.toml.bad` and reported, instead of being silently replaced. Settings are saved atomically.
- A hosts file the app can't write (for example, one protected by an antivirus) is logged once, not every 3 minutes.
- `release.ps1` retries signing while an antivirus scans the new exe, judges native tools by their exit code (Windows PowerShell 5.1), and refuses to finish if the signer isn't pinned.

### Fixed

- **Lost or corrupted packets on stop.** Packets could be lost, or memory freed while still in use, when the TLS worker stopped. Waiting now uses a blocking receive plus a dedicated hold timer, instead of the `windivert` crate's `recv_wait`, which cancels I/O without waiting for it.
- **Startup task privilege escalation.** The task XML is now staged in `%SystemRoot%\Temp` under an unpredictable name and created exclusively. Before, a medium-integrity process could tamper with it.
- **DNS parser.** Pointer loops and reserved label types are rejected. When the shared IP table is full, both maps are cleared so shared addresses never look target-only.
- **Packet parser:** IPv4 headers shorter than 20 bytes and TCP data offsets below 20 are rejected.
- **DNS proxy:** a pending query is registered before it is sent, so a fast reply is never dropped.
- **Hosts file:**
  - An orphan BEGIN marker no longer deletes the user's lines.
  - Unreadable or non-UTF-8 hosts files are left untouched.
  - Discovered names can never inject a hosts line.
- **Extra domains:** invalid entries (bare TLDs, URLs) are skipped with a log line, and an invalid fake SNI falls back to the default.
- **Doctor and DNS workers:** they now wake the window when they finish, and a crashed worker is detected instead of waiting forever.
- **Automatic fixer:** with no internet at all it stops early and restores the original settings.

## [1.0.0] - 2026-11-26

First public release.

- Single `easy-dpi.exe`, with WinDivert linked in and the driver embedded.
- Six TLS desync presets, with a tested default: a low-TTL fake plus a split after 2 bytes.
- DNS fix: packet redirect plus a hosts-file pin, for ISPs that poison DNS.
- Diagnostics with an automatic problem-fixer that changes only easy-dpi's own settings.
- Tray icon, run at Windows startup without a UAC prompt, single instance.

[1.1.3]: https://github.com/Konstrukturmx/easy-dpi/compare/v1.1.2...v1.1.3
[1.1.2]: https://github.com/Konstrukturmx/easy-dpi/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/Konstrukturmx/easy-dpi/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/Konstrukturmx/easy-dpi/compare/v1.0...v1.1.0
[1.0.0]: https://github.com/Konstrukturmx/easy-dpi/releases/tag/v1.0
