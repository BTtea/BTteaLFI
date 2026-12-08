# BTteaLFI
# Copyright (C) 2024-2025 BTtea
#
# This file is licensed under GPLv2. See LICENSE.txt for details.

from datetime import datetime


class ANSIColors:
    TIME        = '\033[38;5;44m'
    TRAFFIC_OUT = '\033[38;2;136;23;152m'
    TRAFFIC_IN  = '\033[48;2;136;23;152m'
    PAYLOAD     = '\033[38;5;44m'
    DEBUG       = '\033[38;5;33m'
    INFO        = '\033[38;5;40m'
    WARNING     = '\033[38;5;184m'
    ERROR       = '\033[38;5;160m'
    CRITICAL    = '\033[48;5;160m'
    BOLD        = '\033[1m'
    UNDERLINE   = '\033[4m'
    RESET       = '\033[0m'


EVENT_COLORS = {
    'ERROR':       ANSIColors.ERROR,
    'CRITICAL':    ANSIColors.CRITICAL,
    'INFO':        ANSIColors.INFO,
    'WARNING':     ANSIColors.WARNING,
    'DEBUG':       ANSIColors.DEBUG,
    'PAYLOAD':     ANSIColors.PAYLOAD,
    'TRAFFIC OUT': ANSIColors.TRAFFIC_OUT,
    'TRAFFIC IN':  ANSIColors.TRAFFIC_IN,
}

EVENT_MIN_LEVEL = {
    'ERROR':       0,
    'CRITICAL':    0,
    'INFO':        1,
    'WARNING':     1,
    'DEBUG':       2,
    'PAYLOAD':     3,
    'TRAFFIC OUT': 4,
    'TRAFFIC IN':  5,
}


class Logger:
    def __init__(self, verbosity=1):
        self.verbosity = verbosity

    def set_verbosity(self, level):
        self.verbosity = level

    def log(self, event, message, bold=False):
        min_level = EVENT_MIN_LEVEL.get(event, 0)
        if self.verbosity < min_level:
            return
        color = EVENT_COLORS.get(event, '')
        bold_prefix = ANSIColors.BOLD if bold else ''
        timestamp = datetime.now().strftime('%H:%M:%S')
        line = (
            f"[{ANSIColors.TIME}{timestamp}{ANSIColors.RESET}] "
            f"[{bold_prefix}{color}{event}{ANSIColors.RESET}] "
            f"{bold_prefix}{message}{ANSIColors.RESET}"
        )
        print(line)

    def critical(self, msg):
        self.log('CRITICAL', msg)

    def error(self, msg):
        self.log('ERROR', msg)

    def warning(self, msg, bold=False):
        self.log('WARNING', msg, bold=bold)

    def info(self, msg, bold=False):
        self.log('INFO', msg, bold=bold)

    def debug(self, msg):
        self.log('DEBUG', msg)

    def payload(self, msg):
        self.log('PAYLOAD', msg)

    def traffic_out(self, msg):
        self.log('TRAFFIC OUT', msg)

    def traffic_in(self, msg):
        self.log('TRAFFIC IN', msg)


def ask_question(question, choices, default, batch=False, answers=None):
    choices_upper = [c.upper() for c in choices]
    default = default.upper()

    while True:
        print(f"{ANSIColors.BOLD}{question}{ANSIColors.RESET}", end='')

        if batch:
            choice = ''
            if answers:
                for ans in answers:
                    parts = ans.split('=', 1)
                    if len(parts) == 2 and parts[0] in question:
                        choice = parts[1].upper()
                        if choice not in choices_upper:
                            print(f"\n[ERROR] Incorrect usage of the '--answer' option. Refer to the correct format (e.g. \"quit=N,follow=N\")")
                            raise SystemExit(1)
                        break
            if not choice:
                choice = default
            print(choice)
            return choice

        choice = input().upper()
        if choice in choices_upper:
            return choice


def random_string(length=6):
    from random import choices
    from string import ascii_letters
    return ''.join(choices(ascii_letters, k=length))


def formatted_size(s):
    num = len(s)
    for unit in ('B', 'KB', 'MB', 'GB'):
        if num < 1024:
            return f'{num:.2f}'.rstrip('0').rstrip('.') + f' {unit}'
        num /= 1024
    return f'{num:.2f}'.rstrip('0').rstrip('.') + ' TB'


def http_code_status(code):
    status_map = {
        200: 'OK', 204: 'No Content', 301: 'Moved Permanently',
        302: 'Found', 400: 'Bad Request', 401: 'Unauthorized',
        403: 'Forbidden', 404: 'Not Found', 500: 'Internal Server Error',
        502: 'Bad Gateway', 503: 'Service Unavailable', 504: 'Gateway Timeout',
    }
    reason = status_map.get(code, 'Unknown')
    return f"{code} ('{reason}')"
