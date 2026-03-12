#!/usr/bin/env python3
"""
SSL Certificate Monitor - Track certificate expiration across services.

Zero external dependencies (Python stdlib only).
Monitors SSL/TLS certificates and alerts on impending expiration.
"""

import argparse
import json
import os
import socket
import ssl
import subprocess
import sys
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from concurrent.futures import ThreadPoolExecutor, as_completed


# Default configuration
DEFAULT_CONFIG_DIR = Path.home() / ".config" / "ssl-cert-monitor"
DEFAULT_CONFIG_FILE = DEFAULT_CONFIG_DIR / "config.json"
DEFAULT_WARN_DAYS = 30
DEFAULT_CRIT_DAYS = 7
DEFAULT_TIMEOUT = 10


@dataclass
class CertInfo:
    """Certificate information for a single endpoint."""
    host: str
    port: int
    issuer: str
    subject: str
    not_before: str
    not_after: str
    days_remaining: int
    serial: str
    san: list
    status: str  # ok, warning, critical, expired, error
    error: Optional[str] = None
    
    def to_dict(self):
        return asdict(self)


def get_cert_info(host: str, port: int = 443, timeout: int = DEFAULT_TIMEOUT,
                  warn_days: int = DEFAULT_WARN_DAYS, crit_days: int = DEFAULT_CRIT_DAYS) -> CertInfo:
    """Fetch SSL certificate information from a host."""
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE  # Allow self-signed certs
        
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert(binary_form=True)
                
        # Parse the certificate using openssl (stdlib ssl doesn't give us much)
        # We'll use the binary cert and parse it
        import tempfile
        with tempfile.NamedTemporaryFile(mode='wb', suffix='.der', delete=False) as f:
            f.write(cert)
            cert_file = f.name
        
        try:
            # Convert DER to text and parse
            result = subprocess.run(
                ['openssl', 'x509', '-inform', 'DER', '-in', cert_file, '-noout',
                 '-subject', '-issuer', '-dates', '-serial', '-ext', 'subjectAltName'],
                capture_output=True, text=True, timeout=timeout
            )
            
            if result.returncode != 0:
                raise ValueError(f"openssl error: {result.stderr}")
            
            output = result.stdout
            
            # Parse the output
            issuer = ""
            subject = ""
            not_before = ""
            not_after = ""
            serial = ""
            san = []
            
            for line in output.split('\n'):
                line = line.strip()
                if line.startswith('subject='):
                    subject = line[8:].strip()
                elif line.startswith('issuer='):
                    issuer = line[7:].strip()
                elif line.startswith('notBefore='):
                    not_before = line[10:].strip()
                elif line.startswith('notAfter='):
                    not_after = line[9:].strip()
                elif line.startswith('serial='):
                    serial = line[7:].strip()
                elif 'DNS:' in line:
                    # Parse SAN entries
                    parts = line.split(',')
                    for part in parts:
                        part = part.strip()
                        if part.startswith('DNS:'):
                            san.append(part[4:])
            
            # Calculate days remaining
            try:
                # Parse openssl date format: "Mar 12 07:00:00 2026 GMT"
                expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                expiry = expiry.replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                days_remaining = (expiry - now).days
            except ValueError:
                # Try alternative format
                try:
                    expiry = datetime.strptime(not_after, "%b  %d %H:%M:%S %Y %Z")
                    expiry = expiry.replace(tzinfo=timezone.utc)
                    now = datetime.now(timezone.utc)
                    days_remaining = (expiry - now).days
                except ValueError:
                    days_remaining = -999
            
            # Determine status
            if days_remaining < 0:
                status = "expired"
            elif days_remaining <= crit_days:
                status = "critical"
            elif days_remaining <= warn_days:
                status = "warning"
            else:
                status = "ok"
            
            return CertInfo(
                host=host,
                port=port,
                issuer=issuer,
                subject=subject,
                not_before=not_before,
                not_after=not_after,
                days_remaining=days_remaining,
                serial=serial,
                san=san,
                status=status
            )
            
        finally:
            os.unlink(cert_file)
            
    except socket.timeout:
        return CertInfo(
            host=host, port=port, issuer="", subject="", not_before="", not_after="",
            days_remaining=-1, serial="", san=[], status="error",
            error="Connection timeout"
        )
    except socket.gaierror as e:
        return CertInfo(
            host=host, port=port, issuer="", subject="", not_before="", not_after="",
            days_remaining=-1, serial="", san=[], status="error",
            error=f"DNS resolution failed: {e}"
        )
    except ConnectionRefusedError:
        return CertInfo(
            host=host, port=port, issuer="", subject="", not_before="", not_after="",
            days_remaining=-1, serial="", san=[], status="error",
            error="Connection refused"
        )
    except Exception as e:
        return CertInfo(
            host=host, port=port, issuer="", subject="", not_before="", not_after="",
            days_remaining=-1, serial="", san=[], status="error",
            error=str(e)
        )


def load_config() -> dict:
    """Load configuration from file."""
    if DEFAULT_CONFIG_FILE.exists():
        with open(DEFAULT_CONFIG_FILE) as f:
            return json.load(f)
    return {}


def save_config(config: dict):
    """Save configuration to file."""
    DEFAULT_CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    with open(DEFAULT_CONFIG_FILE, 'w') as f:
        json.dump(config, f, indent=2)


def create_sample_config():
    """Create a sample configuration file."""
    sample = {
        "warn_days": 30,
        "crit_days": 7,
        "timeout": 10,
        "endpoints": [
            {"host": "friday.bwortman.us", "port": 443, "name": "Friday Gateway"},
            {"host": "friday-ui.bwortman.us", "port": 443, "name": "Friday UI"},
            {"host": "friday-voice.bwortman.us", "port": 443, "name": "Friday Voice"},
            {"host": "google.com", "port": 443, "name": "Google (reference)"}
        ],
        "telegram": {
            "enabled": False,
            "bot_token": "",
            "chat_id": ""
        }
    }
    return sample


# Terminal colors
class Colors:
    RED = '\033[91m'
    YELLOW = '\033[93m'
    GREEN = '\033[92m'
    CYAN = '\033[96m'
    GRAY = '\033[90m'
    BOLD = '\033[1m'
    RESET = '\033[0m'


def colorize(text: str, color: str) -> str:
    """Apply color if stdout is a TTY."""
    if sys.stdout.isatty():
        return f"{color}{text}{Colors.RESET}"
    return text


def status_color(status: str) -> str:
    """Get color for status."""
    return {
        'ok': Colors.GREEN,
        'warning': Colors.YELLOW,
        'critical': Colors.RED,
        'expired': Colors.RED,
        'error': Colors.GRAY
    }.get(status, Colors.RESET)


def status_emoji(status: str) -> str:
    """Get emoji for status."""
    return {
        'ok': '✓',
        'warning': '⚠',
        'critical': '✗',
        'expired': '💀',
        'error': '?'
    }.get(status, '?')


def print_cert_info(cert: CertInfo, verbose: bool = False, name: str = ""):
    """Print certificate information to terminal."""
    status_sym = status_emoji(cert.status)
    status_col = status_color(cert.status)
    
    display_name = name or cert.host
    endpoint = f"{cert.host}:{cert.port}" if cert.port != 443 else cert.host
    
    if cert.status == "error":
        print(f"{colorize(status_sym, status_col)} {display_name} ({endpoint})")
        print(f"  {colorize(f'Error: {cert.error}', Colors.GRAY)}")
        return
    
    days_str = f"{cert.days_remaining} days"
    if cert.days_remaining < 0:
        days_str = colorize("EXPIRED", Colors.RED)
    elif cert.days_remaining <= 7:
        days_str = colorize(days_str, Colors.RED)
    elif cert.days_remaining <= 30:
        days_str = colorize(days_str, Colors.YELLOW)
    else:
        days_str = colorize(days_str, Colors.GREEN)
    
    print(f"{colorize(status_sym, status_col)} {colorize(display_name, Colors.BOLD)} ({endpoint})")
    print(f"  Expires: {cert.not_after} ({days_str})")
    
    if verbose:
        print(f"  Subject: {cert.subject}")
        print(f"  Issuer:  {cert.issuer}")
        print(f"  Serial:  {cert.serial}")
        if cert.san:
            print(f"  SANs:    {', '.join(cert.san[:5])}" + 
                  (f" (+{len(cert.san)-5} more)" if len(cert.san) > 5 else ""))


def check_endpoints(endpoints: list, timeout: int, warn_days: int, crit_days: int,
                   verbose: bool = False) -> list:
    """Check multiple endpoints in parallel."""
    results = []
    
    with ThreadPoolExecutor(max_workers=10) as executor:
        futures = {}
        for ep in endpoints:
            host = ep.get('host') or ep
            port = ep.get('port', 443) if isinstance(ep, dict) else 443
            name = ep.get('name', '') if isinstance(ep, dict) else ''
            
            future = executor.submit(get_cert_info, host, port, timeout, warn_days, crit_days)
            futures[future] = (host, port, name)
        
        for future in as_completed(futures):
            host, port, name = futures[future]
            cert = future.result()
            results.append({'cert': cert, 'name': name})
    
    return results


def send_telegram_alert(config: dict, results: list):
    """Send alert via Telegram for expiring/expired certs."""
    telegram_config = config.get('telegram', {})
    if not telegram_config.get('enabled'):
        return
    
    bot_token = telegram_config.get('bot_token')
    chat_id = telegram_config.get('chat_id')
    
    if not bot_token or not chat_id:
        return
    
    # Filter for problems
    problems = [r for r in results if r['cert'].status in ('warning', 'critical', 'expired', 'error')]
    if not problems:
        return
    
    # Build message
    lines = ["🔐 **SSL Certificate Alert**\n"]
    
    for r in problems:
        cert = r['cert']
        name = r['name'] or cert.host
        emoji = {'warning': '⚠️', 'critical': '🔴', 'expired': '💀', 'error': '❓'}.get(cert.status, '❓')
        
        if cert.status == 'error':
            lines.append(f"{emoji} **{name}**: {cert.error}")
        else:
            lines.append(f"{emoji} **{name}**: {cert.days_remaining} days remaining")
    
    message = '\n'.join(lines)
    
    # Send via curl (avoids urllib SSL issues)
    import urllib.request
    import urllib.parse
    
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    data = urllib.parse.urlencode({
        'chat_id': chat_id,
        'text': message,
        'parse_mode': 'Markdown'
    }).encode()
    
    try:
        req = urllib.request.Request(url, data=data)
        urllib.request.urlopen(req, timeout=10)
    except Exception as e:
        print(f"Failed to send Telegram alert: {e}", file=sys.stderr)


def cmd_check(args):
    """Check certificates for configured endpoints."""
    config = load_config()
    
    if args.host:
        # Single host mode
        endpoints = [{'host': args.host, 'port': args.port, 'name': ''}]
    else:
        endpoints = config.get('endpoints', [])
        if not endpoints:
            print("No endpoints configured. Use 'ssl-cert-monitor init' to create config.")
            print("Or check a single host: ssl-cert-monitor check example.com")
            return 1
    
    warn_days = args.warn_days or config.get('warn_days', DEFAULT_WARN_DAYS)
    crit_days = args.crit_days or config.get('crit_days', DEFAULT_CRIT_DAYS)
    timeout = args.timeout or config.get('timeout', DEFAULT_TIMEOUT)
    
    results = check_endpoints(endpoints, timeout, warn_days, crit_days, args.verbose)
    
    # Sort by days remaining (problems first)
    results.sort(key=lambda r: (
        0 if r['cert'].status == 'error' else r['cert'].days_remaining
    ))
    
    if args.json:
        output = {
            'checked_at': datetime.now(timezone.utc).isoformat(),
            'certificates': [
                {**r['cert'].to_dict(), 'display_name': r['name']}
                for r in results
            ]
        }
        print(json.dumps(output, indent=2))
    else:
        print(f"\n{colorize('SSL Certificate Status', Colors.BOLD)}")
        print("=" * 50)
        
        for r in results:
            print_cert_info(r['cert'], args.verbose, r['name'])
            print()
        
        # Summary
        ok = sum(1 for r in results if r['cert'].status == 'ok')
        warn = sum(1 for r in results if r['cert'].status == 'warning')
        crit = sum(1 for r in results if r['cert'].status in ('critical', 'expired'))
        err = sum(1 for r in results if r['cert'].status == 'error')
        
        summary_parts = []
        if ok:
            summary_parts.append(colorize(f"{ok} OK", Colors.GREEN))
        if warn:
            summary_parts.append(colorize(f"{warn} Warning", Colors.YELLOW))
        if crit:
            summary_parts.append(colorize(f"{crit} Critical", Colors.RED))
        if err:
            summary_parts.append(colorize(f"{err} Error", Colors.GRAY))
        
        print(f"Summary: {' | '.join(summary_parts)}")
    
    # Send alerts if configured
    if args.notify or (not args.no_notify and config.get('telegram', {}).get('enabled')):
        send_telegram_alert(config, results)
    
    # Exit code based on worst status
    if any(r['cert'].status in ('critical', 'expired') for r in results):
        return 2
    elif any(r['cert'].status == 'warning' for r in results):
        return 1
    elif any(r['cert'].status == 'error' for r in results):
        return 3
    return 0


def cmd_init(args):
    """Initialize configuration file."""
    if DEFAULT_CONFIG_FILE.exists() and not args.force:
        print(f"Config already exists at {DEFAULT_CONFIG_FILE}")
        print("Use --force to overwrite.")
        return 1
    
    sample = create_sample_config()
    save_config(sample)
    print(f"Created sample config at {DEFAULT_CONFIG_FILE}")
    print("\nEdit the file to add your endpoints and configure alerts.")
    print("\nExample endpoints:")
    print('  {"host": "example.com", "port": 443, "name": "Example Site"}')
    return 0


def cmd_add(args):
    """Add an endpoint to the configuration."""
    config = load_config()
    if 'endpoints' not in config:
        config['endpoints'] = []
    
    endpoint = {'host': args.host, 'port': args.port}
    if args.name:
        endpoint['name'] = args.name
    
    # Check for duplicates
    for ep in config['endpoints']:
        if ep.get('host') == args.host and ep.get('port', 443) == args.port:
            print(f"Endpoint {args.host}:{args.port} already exists.")
            return 1
    
    config['endpoints'].append(endpoint)
    save_config(config)
    print(f"Added {args.host}:{args.port}" + (f" ({args.name})" if args.name else ""))
    return 0


def cmd_remove(args):
    """Remove an endpoint from configuration."""
    config = load_config()
    endpoints = config.get('endpoints', [])
    
    original_len = len(endpoints)
    config['endpoints'] = [
        ep for ep in endpoints 
        if not (ep.get('host') == args.host and ep.get('port', 443) == args.port)
    ]
    
    if len(config['endpoints']) == original_len:
        print(f"Endpoint {args.host}:{args.port} not found.")
        return 1
    
    save_config(config)
    print(f"Removed {args.host}:{args.port}")
    return 0


def cmd_list(args):
    """List configured endpoints."""
    config = load_config()
    endpoints = config.get('endpoints', [])
    
    if not endpoints:
        print("No endpoints configured.")
        return 0
    
    print(f"\n{colorize('Configured Endpoints', Colors.BOLD)}")
    print("-" * 40)
    
    for ep in endpoints:
        host = ep.get('host', ep) if isinstance(ep, dict) else ep
        port = ep.get('port', 443) if isinstance(ep, dict) else 443
        name = ep.get('name', '') if isinstance(ep, dict) else ''
        
        display = f"{host}:{port}"
        if name:
            display = f"{name} ({display})"
        print(f"  • {display}")
    
    print(f"\nTotal: {len(endpoints)} endpoint(s)")
    
    # Show alert config
    telegram = config.get('telegram', {})
    if telegram.get('enabled'):
        print(f"\n{colorize('Alerts:', Colors.CYAN)} Telegram enabled")
    
    return 0


def cmd_watch(args):
    """Continuously monitor certificates."""
    import time
    
    config = load_config()
    interval = args.interval or config.get('watch_interval', 3600)  # Default: 1 hour
    
    print(f"Watching certificates every {interval} seconds. Press Ctrl+C to stop.\n")
    
    try:
        while True:
            # Clear screen for fresh output
            if sys.stdout.isatty():
                print("\033[2J\033[H", end="")
            
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print(f"SSL Certificate Monitor - {timestamp}")
            print("=" * 50)
            
            # Run check
            args.json = False
            args.notify = True
            args.no_notify = False
            args.verbose = args.verbose if hasattr(args, 'verbose') else False
            args.host = None
            args.warn_days = None
            args.crit_days = None
            args.timeout = None
            
            cmd_check(args)
            
            print(f"\nNext check in {interval} seconds...")
            time.sleep(interval)
            
    except KeyboardInterrupt:
        print("\nStopped.")
        return 0


def main():
    parser = argparse.ArgumentParser(
        description="SSL Certificate Monitor - Track certificate expiration",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  ssl-cert-monitor check                    # Check all configured endpoints
  ssl-cert-monitor check example.com        # Check single host
  ssl-cert-monitor check example.com -p 8443 # Custom port
  ssl-cert-monitor check --json             # JSON output
  ssl-cert-monitor check -v                 # Verbose output
  ssl-cert-monitor init                     # Create sample config
  ssl-cert-monitor add example.com -n "My Site"  # Add endpoint
  ssl-cert-monitor list                     # List configured endpoints
  ssl-cert-monitor watch                    # Continuous monitoring
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Commands')
    
    # check command
    check_parser = subparsers.add_parser('check', help='Check certificate(s)')
    check_parser.add_argument('host', nargs='?', help='Hostname to check (optional)')
    check_parser.add_argument('-p', '--port', type=int, default=443, help='Port (default: 443)')
    check_parser.add_argument('-w', '--warn-days', type=int, help='Warning threshold in days')
    check_parser.add_argument('-c', '--crit-days', type=int, help='Critical threshold in days')
    check_parser.add_argument('-t', '--timeout', type=int, help='Connection timeout in seconds')
    check_parser.add_argument('-j', '--json', action='store_true', help='JSON output')
    check_parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    check_parser.add_argument('--notify', action='store_true', help='Send alerts')
    check_parser.add_argument('--no-notify', action='store_true', help='Suppress alerts')
    check_parser.set_defaults(func=cmd_check)
    
    # init command
    init_parser = subparsers.add_parser('init', help='Initialize configuration')
    init_parser.add_argument('-f', '--force', action='store_true', help='Overwrite existing config')
    init_parser.set_defaults(func=cmd_init)
    
    # add command
    add_parser = subparsers.add_parser('add', help='Add endpoint to config')
    add_parser.add_argument('host', help='Hostname')
    add_parser.add_argument('-p', '--port', type=int, default=443, help='Port')
    add_parser.add_argument('-n', '--name', help='Display name')
    add_parser.set_defaults(func=cmd_add)
    
    # remove command
    remove_parser = subparsers.add_parser('remove', help='Remove endpoint from config')
    remove_parser.add_argument('host', help='Hostname')
    remove_parser.add_argument('-p', '--port', type=int, default=443, help='Port')
    remove_parser.set_defaults(func=cmd_remove)
    
    # list command
    list_parser = subparsers.add_parser('list', help='List configured endpoints')
    list_parser.set_defaults(func=cmd_list)
    
    # watch command
    watch_parser = subparsers.add_parser('watch', help='Continuous monitoring')
    watch_parser.add_argument('-i', '--interval', type=int, help='Check interval in seconds')
    watch_parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    watch_parser.set_defaults(func=cmd_watch)
    
    args = parser.parse_args()
    
    if not args.command:
        # Default to check
        args.command = 'check'
        args.host = None
        args.port = 443
        args.warn_days = None
        args.crit_days = None
        args.timeout = None
        args.json = False
        args.verbose = False
        args.notify = False
        args.no_notify = False
        args.func = cmd_check
    
    if hasattr(args, 'func'):
        sys.exit(args.func(args))
    else:
        parser.print_help()
        sys.exit(0)


if __name__ == '__main__':
    main()
