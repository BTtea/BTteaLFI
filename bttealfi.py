# BTteaLFI
# Copyright (C) 2024-2025 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

import os
import sys
sys.dont_write_bytecode = True

from datetime import datetime
from lib.cli import parse_args, show_logo
from lib.config import ScanConfig
from lib.http_client import HTTPClient
from lib.scanner import Scanner, ScanResult
from lib.session import session_key, load_session, save_session, flush_session
from lib.lfi_shell import show_findings, run_lfi_shell
from lib.os_shell import run_os_shell


def main(argv):
    if len(argv) == 1:
        print(f"usage: {argv[0]} [-h | --help]")
        return

    if '--version' not in argv:
        show_logo(ScanConfig.VERSION, ScanConfig.GITHUB_URL)

    args = parse_args(argv, ScanConfig.VERSION)

    print("[!] legal disclaimer: Usage of bttealfi for attacking targets without "
          "prior mutual consent is illegal. It is the end user's responsibility to "
          "obey all applicable local, state and federal laws. Developers assume no "
          "liability and are not responsible for any misuse or damage caused by this program\n")

    print(f"[*] starting @ {datetime.now().strftime('%H:%M:%S')} /{datetime.now().strftime('%Y-%m-%d')}/\n")

    config = ScanConfig(args)
    config.validate()

    client = HTTPClient(config)

    # Test connectivity
    config.logger.info('testing connection URL')
    try:
        initial_response = client.send_request()
    except Exception:
        config.logger.critical("can't establish connection")
        return

    if not initial_response or initial_response in ('Q', ''):
        config.logger.critical("can't establish connection")
        return

    if initial_response.status_code != 200:
        config.logger.debug(f'got the http code {initial_response.status_code}')

    domain, digest = session_key(config.target)

    # Handle session flush
    if config.flush_session:
        flush_session(domain)
    elif config.flush_current_session:
        flush_session(domain, digest)

    # Check for existing session
    if config.fresh_queries:
        cached = None
    else:
        cached = load_session(domain, digest)

    if cached:
        result = ScanResult.from_dict(cached)
        for f in result.findings:
            if f.technique_type == 'absolute path':
                config.found_absolute = True
            elif f.technique_type == 'relative path' and f.move:
                config.found_move = f.move
    else:
        scanner = Scanner(config, client)
        scanner.run_fingerprint(initial_response)

        result = scanner.run_scan()

        if result.has_findings() and not config.fresh_queries:
            save_session(domain, digest, result.to_dict())

    if result.has_findings():
        show_findings(result)

        if config.os_shell:
            run_os_shell(config, client, result)

        if config.lfi_shell:
            run_lfi_shell(config, client, result)

        save_path = os.path.normpath(
            os.path.join(os.getcwd(), '.saves', domain, f'{digest}.json'))
        print()
        config.logger.info(f"fetched data logged to text files under '{save_path}'")
    else:
        config.logger.critical(
            "all tested parameters do not appear to be injectable. "
            "Try to increase values for '--level' options if you wish to perform more tests. "
            "If you suspect that there is some kind of protection mechanism involved (e.g. WAF) "
            "maybe you could try to use option '--tamper' (e.g. '--tamper dotslashobfuscate') "
            "and/or switch '--random-agent'")

    print(f"\n[*] ending @ {datetime.now().strftime('%H:%M:%S')} /{datetime.now().strftime('%Y-%m-%d')}/\n")


if __name__ == '__main__':
    try:
        main(sys.argv)
    except KeyboardInterrupt:
        print('\nReceived Ctrl+C interrupt signal')
