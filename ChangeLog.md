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