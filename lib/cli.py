# BTteaLFI
# Copyright (C) 2024-2027 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

from argparse import ArgumentParser, SUPPRESS
from lib.logger import ANSIColors


def show_logo(version, url):
    c = ANSIColors
    print()
    print(f'     /{c.INFO} ┳┓┏┳┓     ┓ ┏┓┳{c.RESET}  v{version}')
    print(f'    / {c.INFO} ┣┫ ┃ ╋┏┓┏┓┃ ┣ ┃{c.RESET}')
    print(f' . /  {c.INFO} ┻┛ ┻ ┗┗ ┗┻┗┛┻ ┻{c.RESET}  {url}')
    print()


def parse_args(argv, version):
    parser = ArgumentParser(prog=argv[0], usage=SUPPRESS)

    # Target
    g_target = parser.add_argument_group('Target')
    g_target.add_argument('-u', '--url', type=str, default='', help='input URL')
    g_target.add_argument('-r', type=str, metavar='REQUESTFILE', default='',
                          help='Load HTTP request from a file (e.g. saved from Burp Suite)')
    g_target.add_argument('--data', type=str, default='', help='POST data')
    g_target.add_argument('--force-ssl', default=False, action='store_true',
                          help='Force usage of SSL/HTTPS for requests (useful with -r)')

    # General
    g_general = parser.add_argument_group('General')
    g_general.add_argument('--version', action='version', version=version,
                           help="Show program's version number and exits")
    g_general.add_argument('-v', type=int, metavar='DEBUG_LEVEL',
                           choices=[0, 1, 2, 3, 4, 5, 6], default=1,
                           help='debug information')

    # Request
    g_request = parser.add_argument_group('Request')
    g_request.add_argument('--method', type=str, default='GET', help='Method')
    g_request.add_argument('--cookie', type=str, default='', help='cookie session')
    g_request.add_argument('-H', '--header', default=[], action='append', type=str,
                           help='headers')
    g_request.add_argument('--random-agent', default=False, action='store_true',
                           help='Use randomly selected HTTP User-Agent header value')
    g_request.add_argument('--tamper', default='', type=str, help='tamper file')
    g_request.add_argument('--timeout', type=int, metavar='Number', default=None,
                           help='Time to wait for the web page response, default is 5 seconds (30 when using proxy)')
    g_request.add_argument('--retries', type=int, metavar='Number', default=5,
                           help='Number of retries on connection failure, default is 5')
    g_request.add_argument('--proxy', type=str, default='',
                           help='Use a proxy (e.g. --proxy "http://127.0.0.1:8080" '
                                'or --proxy "socks5://127.0.0.1:9050")')
    g_request.add_argument('--proxy-cred', type=str, default='',
                           help='Proxy authentication credentials (username:password)')
    g_request.add_argument('--proxy-file', type=str, default='',
                           help='Load proxy list from file for round-robin rotation')
    g_request.add_argument('--tor', default=False, action='store_true',
                           help='Use Tor anonymity network '
                                '(default: SOCKS5 127.0.0.1:9050)')
    g_request.add_argument('--tor-port', type=int, default=9050,
                           help='Set Tor proxy port (default: 9050)')
    g_request.add_argument('--tor-type', type=str, default='SOCKS5',
                           choices=['SOCKS4', 'SOCKS5', 'HTTP'],
                           help='Set Tor proxy type (default: SOCKS5)')
    g_request.add_argument('--check-tor', default=False, action='store_true',
                           help='Check that Tor is used properly')

    # Testing
    g_test = parser.add_argument_group('Testing')
    g_test.add_argument('--prefix', type=str, default='', help='Specify prefix')
    g_test.add_argument('--suffix', type=str, default='', help='Specify suffix')
    g_technique = parser.add_mutually_exclusive_group()
    g_technique.add_argument('--technique', type=str, default='',
                        help='Specify testing techniques: AP, RP, PHP_F, ST, WRAP, RFI, SSRF, GOP, RC, SUP, PEAR, CGI')
    g_technique.add_argument('--skip-technique', type=str, default='',
                        help='Skip specified testing techniques (e.g. --skip-technique AP,ST)')
    g_test.add_argument('--php-wrap', type=str, default='/etc/passwd',
                        help="Default test keywords for 'php://filter'")
    g_test.add_argument('--suffix-ext', type=str, default='',
                        help="Forced file extension appended by include() "
                             "(e.g. --suffix-ext .php)")
    g_test.add_argument('--rc-count', type=int, default=500,
                        help='Max race condition attempts for RC/SUP techniques. Default: 500')
    g_test.add_argument('--tmp-dir', type=str, default='',
                        help='Custom temp directory for RC/SUP webshell placement '
                             '(e.g. --tmp-dir /tmp or --tmp-dir C:/xampp/tmp)')
    g_test.add_argument('--level', type=int, choices=[1, 2, 3], default=1,
                        help='File type detection level. Default: 1')
    g_test.add_argument('--backend-app', type=str,
                        choices=['all', 'php', 'aspx', 'jsp'], default='all',
                        help='Web backend technology (php, aspx, jsp). Default: all.')
    g_test.add_argument('--os-shell', default=False, action='store_true',
                        help='Prompt for an interactive OS command shell via RCE')
    g_test.add_argument('--web-root', type=str, default='',
                        help='Web document root path for webshell upload '
                             '(e.g. /var/www/html). Auto-detected if omitted')
    g_test.add_argument('--direct-pwn', default=False, action='store_true',
                        help='Skip webshell upload and use direct command '
                             'execution mode (CVE-2024-2961)')
    g_test.add_argument('--lfi-shell', default=False, action='store_true',
                        help='Prompt for an interactive LFI shell')

    # Log Poisoning
    g_poison = parser.add_argument_group('Log Poisoning')
    g_poison.add_argument('--poison-service', type=str, default='',
                          choices=['', 'apache', 'nginx', 'iis', 'litespeed',
                                   'lighttpd', 'ssh', 'ftp', 'mail', 'smb', 'all'],
                          help='Specify log poisoning target service for os-shell '
                               '(apache, nginx, iis, litespeed, lighttpd, '
                               'ssh, ftp, mail, smb, all)')
    g_poison.add_argument('--log-path', type=str, default='',
                          help='Custom log file path (requires --poison-service)')
    g_poison.add_argument('--ssh-port', type=int, default=22,
                          help='SSH service port for auth log poisoning (default: 22)')
    g_poison.add_argument('--ftp-port', type=int, default=21,
                          help='FTP service port for log poisoning (default: 21)')
    g_poison.add_argument('--smtp-port', type=int, default=25,
                          help='SMTP service port for mail log poisoning (default: 25)')
    g_poison.add_argument('--smb-port', type=int, default=445,
                          help='SMB service port for log poisoning (default: 445)')
    g_poison.add_argument('--fd-range', type=str, metavar='MIN-MAX', default='0-15',
                          help='/proc/self/fd brute-force range (default: 0-15)')

    g_test.add_argument('--move', type=int, metavar='Number', default=8,
                        help='Number of path traversal levels, default is 8')
    g_test.add_argument('--path-depth', type=int, metavar='Number', default=0,
                        help='Traversal range for testing LFI path depth, default is 0')
    g_test.add_argument('--st-range', type=str, metavar='MAX-MIN', default='',
                        help='Suffix truncation test range (e.g. 4096-3900). '
                             'Default: 4096-4000 for Linux, 256-100 for Windows')
    g_test.add_argument('--phpinfo', type=str, metavar='URL', default='',
                        help='URL of a phpinfo() page on the target for race '
                             'condition attacks (e.g. http://target/info.php)')
    g_test.add_argument('--phpinfo-req', type=str, metavar='FILE', default='',
                        help='Load raw HTTP request file for phpinfo (Burp Suite style). '
                             'Use when phpinfo requires POST parameters or custom headers')
    g_test.add_argument('--callback-host', type=str, metavar='HOST', default='',
                        help='Your IP/hostname reachable from the target for '
                             'out-of-band SSRF detection (e.g. 192.168.1.100)')
    g_test.add_argument('--callback-port', type=int, metavar='PORT', default=0,
                        help='Fixed port for the SSRF callback listener. '
                             'Default: random port in 49152-65535')
    g_test.add_argument('--callback-timeout', type=int, metavar='SECONDS', default=5,
                        help='Seconds to wait for RFI/SSRF callback. Default: 5')
    g_test.add_argument('--skip-xss', default=False, action='store_true',
                        help='Skip XSS payload testing')
    g_test.add_argument('--test-skip', type=str, metavar='Prompt', default='',
                        help='Skip payload tests for the specified prompt.')

    # Detection
    g_detect = parser.add_argument_group('Detection')
    g_detect.add_argument('--detect-prefix', type=str, default='',
                          help='Context prefix for LFI file output')
    g_detect.add_argument('--detect-suffix', type=str, default='',
                          help='Context suffix for LFI file output')
    g_detect.add_argument('--dump', default=False, action='store_true',
                          help='Convert text output into a download')

    # Output / Session
    g_session = parser.add_argument_group('Output / Session')
    g_session.add_argument('--batch', default=False, action='store_true',
                           help='Never ask for user input, use the default behavior')
    g_session.add_argument('--answer', type=str, default='',
                           help='Set predefined answers (e.g. "quit=N,follow=N")')
    g_session.add_argument('--flush-session', default=False, action='store_true',
                           help='Flush all session files for current domain')
    g_session.add_argument('--flush-current-session', default=False, action='store_true',
                           help='Flush the session file for the current URL path and parameters only')
    g_session.add_argument('--fresh-queries', default=False, action='store_true',
                           help='Run scan without loading or saving session data')

    # Miscellaneous
    g_misc = parser.add_argument_group('Miscellaneous')
    g_misc.add_argument('--os', type=str, metavar='OS type',
                        choices=['windows', 'linux'], default='all',
                        help='Specify the backend operating system')

    group = parser.add_mutually_exclusive_group()
    group.add_argument('-p', type=str, default='', metavar='PARAM',
                       help='Specify parameters')
    group.add_argument('--skip', type=str, default='', metavar='PARAM',
                       help='skip parameters')

    args = parser.parse_args()
    if not args.url and not args.r:
        parser.error("one of the arguments -u/--url or -r is required")
    args._move_explicitly_set = '--move' in argv
    args._method_explicitly_set = '--method' in argv
    args._php_wrap_explicitly_set = '--php-wrap' in argv
    return args
