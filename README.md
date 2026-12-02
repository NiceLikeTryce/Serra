# Serra

A local Windows antivirus scanner and background file monitor written in Rust. It uses the Rust Boreal YARA matcher and its own scan, update, monitoring and quarantine code. It runs without administrator privileges or a Defender integration.

## Use

Open **Serra.exe**. **Scanner** offers quick, complete and custom scans. Custom scans accept several files and folders. Complete scans visit accessible files on fixed drive letters. Quick scans check Downloads, Desktop, temporary files and startup folders. Reparse points are skipped.

**Protection** lets you choose watched folders. Download protection monitors new and renamed files in your Downloads folder. New files still being written are retried. Selected folders also monitor overwrites; internet-tagged files are rechecked after changes elsewhere. Network locations can be added individually. A confirmed test file, two vendor matches, or a vendor rule plus a hash indicator triggers automatic quarantine. Single-source indicators and on-demand detections go to **Findings** for review. Quarantine encrypts a verified recovery copy with Windows DPAPI before removing the file. In Findings, select individual vault entries or Select all, then Restore or Destroy. Restore verifies the contents before returning a file to its original path. Occupied destinations stay untouched. An exact restored file instance is remembered so the monitor can leave it in place. Save a copy is available for another destination. Destroy permanently removes the encrypted recovery copy.

**Updates** supports manual checks and automatic checks every four hours while signed in. Automatic checks and real-time monitoring share one background process, which can run without the dashboard. Settings offers Background only, Open dashboard, Start minimized and Start manually. The dashboard can be closed. Start manually removes the sign-in entry. Disable both monitoring and automatic updates to stop the background worker. Local settings, reports, encrypted recovery files and definitions are in the current user’s LocalAppData folder under **Serra**.

## Detection and limits

The updater downloads the latest [YARA-Forge Core release](https://github.com/YARAHQ/yara-forge/releases/latest), verifies its published SHA-256 and compiles selected public rules from ESET, Avast, Trellix, WithSecure, Google, Volexity, SEKOIA, HarfangLab, Microsoft, Check Point, BlackBerry, NCSC and Telekom Security. The [Signature Base hash indicators](https://github.com/Neo23x0/signature-base/tree/master/iocs) are checked against their Git blob revision. Each download is over HTTPS. Compiled validation precedes atomic replacement, so a failed update leaves the previous definitions usable. Updates download public data. Scans never submit user files or hashes.

Files are hashed in full. Content-rule inspection covers files up to 32 MiB. ZIP inspection is bounded to two levels, 128 entries and 48 MiB of expanded data per outer file. Timeouts, encrypted members and exceeded limits are reported as partial inspection. Access failures are counted separately. The monitor runs in user mode and does not guarantee interception before execution. Independent malware detection and false-positive benchmarks have not been performed.

## Build

Install stable Rust with the MSVC toolchain and the Windows SDK. From a Visual Studio developer shell run:

~~~powershell
cargo test --release --locked -- --test-threads=1
cargo build --release --locked
~~~

The executable is in **target/release**. The icon is embedded. Inter’s font license is in **assets/OFL.txt**. Detection rules are downloaded at runtime and retain their upstream notices.

The command-line entry points are **--update**, **--quick**, **--complete** and **--scan** followed by one or more file or folder paths. The GUI and command-line scanner use the same engine.
