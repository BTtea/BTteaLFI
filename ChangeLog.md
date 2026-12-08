### 2026/12/08 - v3.0#beta.04

#### New Features
* Added `--phpinfo` parameter to specify the URL of a phpinfo() page on the target, enabling race condition attacks.

* Added phpinfo() LFI race condition technique (`RC`): uploads a PHP payload to the phpinfo page, extracts the temp file path from `$_FILES[tmp_name]`, and uses TCP back-pressure to keep the temp file alive while firing multiple parallel LFI requests. Dummy file uploads are placed after the target file in the multipart body, forcing phpinfo to continue rendering `$_FILES` entries and widening the race window.

* Added session upload progress LFI race condition technique (`RC`): injects PHP code via `PHP_SESSION_UPLOAD_PROGRESS` and races to include the session file via LFI. Automatically extracts `session.save_path`, `session.upload_progress.enabled`, `session.upload_progress.cleanup`, `session.upload_progress.prefix`, and `session.upload_progress.name` from phpinfo output. When `session.upload_progress.cleanup` is Off, skips the race and uses a single request instead. Uses trickle upload (slow chunked sending) to extend the race window, with multiple parallel LFI requests per attempt. Falls back to common default session directories (`/tmp`, `/var/lib/php/sessions`, `/var/lib/php/session`) when `session.save_path` is empty.

* Both race condition attacks are included in the default technique set but silently skip when `--phpinfo` is not provided.

#### Bug Fixes
* Fixed suffix truncation sending the same payload repeatedly for paths without slashes (e.g. `web.config`, `web.xml`). Now skips long path truncation for payloads with no path separator.

* Fixed suffix truncation slash padding to insert from the first slash position instead of always prepending. `etc/passwd` now pads as `etc/////passwd` instead of `/////etc/passwd`.

* Fixed duplicate `Content-Type` header when using `-r` or `--header` to specify a custom Content-Type. The tool no longer adds its auto-detected Content-Type when the user has already defined one.

* Fixed `web server operating system` always showing `Unknown` even when the backend OS was detected during scanning (e.g. via Windows path payloads). The scan result now correctly inherits the OS detected by techniques.

* All SSL/TLS connections now skip certificate verification, matching the behavior of `curl -k`. This allows testing targets with self-signed or invalid certificates.

---

### 2026/12/08 - v3.0#beta.03

#### New Features
* Added `-r` parameter to load raw HTTP request files (Burp Suite style), supporting full header/cookie/method/body extraction with automatic HTTPS detection by port 443.

* Added `--force-ssl` parameter to force HTTPS for requests when using `-r` or `-u`.

* Added automatic JSON POST body enumeration: when `-r` or `--data` contains a JSON body, the scanner auto-detects and iterates over all string values, including nested objects (dot notation: `user.name`) and arrays (index notation: `items[0]`).

* Added suffix truncation testing technique (`ST`): tests null byte truncation (`%00`) for PHP < 5.3.4, and long path truncation by prepending slashes — 4096→4000 for Linux, 256→100 for Windows (configurable via `--st-range`).

* Added `--st-range` parameter for custom suffix truncation range (e.g. `--st-range 4096-3900`).

* Added PHP wrapper detection technique (`WRAP`): tests `data://text/plain;base64,...` (inline data inclusion), `php://input` (POST body inclusion with PHP code execution detection), and `expect://` (command execution — `id` for Linux, `ver` for Windows).

* Added Remote File Inclusion technique (`RFI`): uses out-of-band callback with PHP payload to distinguish code execution (RFI) from content inclusion without execution.

* Added SSRF detection technique (`SSRF`): uses out-of-band callback to detect if the target server makes outbound HTTP requests.

* Added `--callback-host` parameter to specify the attacker's IP for RFI/SSRF out-of-band detection. When not set, the tool prompts with auto-detected local LAN IPs for selection.

* Added `--callback-port` parameter to specify a fixed port for the OOB callback listener. Default: random port in 49152-65535 range.

* New techniques `ST`, `WRAP`, `RFI`, `SSRF` are included in the default technique set alongside `AP`, `RP`, `PHP_F`.

#### Improvements
* `random_string()` now uses `sample` instead of `choices` to guarantee 6 non-repeating random letters.

* Windows suffix truncation warning prompt default changed from `N` to `Y` (continue testing by default).

---

### 2026/12/08 - v3.0#beta.02

#### Improvements
* Added auto-enumeration of GET/POST parameters when no `*` injection marker is present, matching sqlmap-style behavior. The scanner now automatically iterates over all query and POST parameters for testing.

* Added backslash (`\`) variants of all Windows path payloads in `windows.json`. Previously only forward-slash paths (e.g. `C:/Windows/win.ini`) were tested; now both `C:/Windows/win.ini` and `C:\Windows\win.ini` are included for better real-world coverage.

* Fixed payload messages in `windows.json` to correctly reflect the actual slash direction used in each payload. Previously all messages showed backslash regardless of which slash the payload path used.

#### Bug Fixes
* Fixed `Finding.type` shadowing Python's built-in `type()`. Renamed to `Finding.technique_type` across all modules.

* Removed dead code: no-op `self.config.os_type = self.config.os_type` line in scanner.

* Fixed `_xss_heuristic()` to display the correct parameter name instead of the raw injection marker.

* Removed unused `from urllib.parse import urlparse` import in `base.py`.

* Eliminated duplicate `_combine_injection()` from `scanner.py`; unified into a single public `combine_injection()` in `lib/techniques/base.py`.

* Fixed `--move` validation logic: replaced fragile `self.move != 5` check with an explicit `move_explicitly_set` flag set from CLI argv parsing.

---

### 2026/12/08 - v3.0#beta.01

#### Architecture Refactoring
* Full codebase refactoring: split tightly-coupled modules into 12 clean, single-responsibility modules.
  * Removed old modules: `configs/initialization_argv.py`, `configs/setting_data.py`, `lib/attacks/testing_web.py`, `lib/detect/backend_technique.py`, `lib/detect/detection.py`, `lib/exploits/lfi_shell.py`, `lib/exploits/php_wrapper.py`, `lib/http/headers.py`, `lib/http/http_request_param.py`, `lib/http/request_packet.py`, `lib/utils/my_functions.py`.
  * Added new modules: `lib/cli.py`, `lib/config.py`, `lib/fingerprint.py`, `lib/http_client.py`, `lib/lfi_shell.py`, `lib/logger.py`, `lib/payloads.py`, `lib/php_wrapper.py`, `lib/scanner.py`, `lib/session.py`, `lib/tamper.py`, `lib/target.py`, `lib/techniques/`.

* Replaced the 500+ line `find_injection_points` function with three independent technique classes (`AbsolutePathTechnique`, `RelativePathTechnique`, `PhpFilterTechnique`), making it easier to maintain and extend.

* Introduced an immutable `ScanConfig` object, eliminating `deepcopy(target)` workarounds and cleanly separating configuration from mutable scan state.

* Added `ScanResult` with proper serialization/deserialization to replace ad-hoc dicts for scan results.

* Extracted payload loading and filtering into a dedicated `PayloadLoader` module.

#### Bug Fixes
* Fixed `--backend-app` filtering bug: specifying a backend technology (e.g. `--backend-app jsp`) now correctly filters payloads. Root cause was case inconsistency — detection set `backend_app` to uppercase (`'PHP'`) but payload JSON keys are lowercase (`'php'`), causing filter comparison to fail.

* Fixed `http_client.py` using `urlparse()` which truncated payloads containing `#`. Replaced with manual string splitting to preserve `#` and other special characters in the query string.

* Fixed hardcoded `resource%3D` at the end of `build_iconv_chain()` in `php_wrapper.py`. Changed to raw `resource=` to avoid double-encoding (`%253D`) when tamper scripts apply URL encoding.

* Fixed `lfi_shell.py` where the php://filter prefix `php://filter/convert.base64-encode/resource=` was being encoded by `quote()`. Now uses the raw string directly.

* Fixed over-encoding of user input paths in `lfi_shell.py` caused by `quote()` (e.g. `=` encoded as `%3D`). Now only converts spaces to `%20`, leaving all other characters raw for tamper scripts to handle.

#### Preserved
* Preserved all existing CLI parameters, 14 tamper scripts, payload data files, and logo design — none were modified.


### 2025/10/20 - v2.0#beta.02
* Updated the acknowledgements list.

* Added `tamper/urlencode.py` script.

* Fixed some `DebugLevel()` function errors left from older versions:

  * `configs/setting_data.py`

  * `lib/utils/my_functions.py`

* Modularized the payload modification workflow.

* Fixed incorrect display of payload prompts.

* Fixed payloads that failed to target the specified backend technology correctly.

* Fixed an issue where selecting a non-PHP backend still caused PHP wrapper tests and produced an uninitialized `--php-wrapper` parameter prompt.



### 2025/10/01 - v2.0#beta.01
* Refactored most of the codebase and architecture; removed or fixed verbose/inefficient patterns.

* Fixed incorrect prompt display during some testing.

* Fixed XSS where the current parameter marked with * was tested twice.

* Fixed duplicate prompt display for the current parameter marked with *.

* Fixed issues with correctly specifying backend technology and backend OS.

* Added test payloads: JSP → web.xml, ASPX → web.config.

* Optimize parameter display