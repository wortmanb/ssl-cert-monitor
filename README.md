# SSL Certificate Monitor

CLI tool for monitoring SSL/TLS certificate expiration across multiple endpoints. Get alerts before certificates expire.

## Features

- **🔐 Multi-endpoint Monitoring:** Check certificates for multiple hosts/ports in parallel
- **⏰ Expiration Tracking:** Days remaining with configurable warning/critical thresholds
- **📊 Multiple Output Formats:** Colorized terminal, JSON for scripting
- **📱 Telegram Alerts:** Automatic notifications for expiring certificates
- **🔄 Watch Mode:** Continuous monitoring with configurable intervals
- **⚙️ Configuration File:** Persistent endpoint list and settings
- **🎯 Zero Dependencies:** Pure Python stdlib (requires `openssl` CLI)
- **🚦 CI/CD Friendly:** Exit codes for pipeline integration (0=ok, 1=warning, 2=critical, 3=error)

## Installation

```bash
git clone https://github.com/wortmanb/ssl-cert-monitor.git
cd ssl-cert-monitor
./install.sh
```

This creates a symlink at `~/bin/ssl-cert-monitor`.

## Quick Start

```bash
# Check a single host
ssl-cert-monitor check example.com

# Check a host on custom port
ssl-cert-monitor check example.com -p 8443

# Initialize configuration file
ssl-cert-monitor init

# Check all configured endpoints
ssl-cert-monitor check

# Verbose output with certificate details
ssl-cert-monitor check -v

# JSON output for scripting
ssl-cert-monitor check --json
```

## Commands

### `check` - Check Certificate(s)

```bash
# Check all configured endpoints
ssl-cert-monitor check

# Check single host
ssl-cert-monitor check google.com

# Custom port
ssl-cert-monitor check mysite.com -p 8443

# Custom thresholds
ssl-cert-monitor check -w 60 -c 14  # Warn at 60 days, critical at 14

# JSON output
ssl-cert-monitor check --json

# Verbose (show issuer, subject, SANs)
ssl-cert-monitor check -v

# Force send Telegram alerts
ssl-cert-monitor check --notify
```

### `init` - Initialize Configuration

```bash
ssl-cert-monitor init         # Create sample config
ssl-cert-monitor init --force # Overwrite existing
```

Creates `~/.config/ssl-cert-monitor/config.json` with sample endpoints.

### `add` / `remove` - Manage Endpoints

```bash
# Add endpoint
ssl-cert-monitor add mysite.com
ssl-cert-monitor add mysite.com -p 8443 -n "My Site API"

# Remove endpoint
ssl-cert-monitor remove mysite.com
ssl-cert-monitor remove mysite.com -p 8443
```

### `list` - List Configured Endpoints

```bash
ssl-cert-monitor list
```

### `watch` - Continuous Monitoring

```bash
# Watch with default interval (1 hour)
ssl-cert-monitor watch

# Custom interval (5 minutes)
ssl-cert-monitor watch -i 300
```

## Configuration

Configuration is stored at `~/.config/ssl-cert-monitor/config.json`:

```json
{
  "warn_days": 30,
  "crit_days": 7,
  "timeout": 10,
  "endpoints": [
    {"host": "friday.bwortman.us", "port": 443, "name": "Friday Gateway"},
    {"host": "friday-ui.bwortman.us", "port": 443, "name": "Friday UI"},
    {"host": "google.com", "port": 443, "name": "Google (reference)"}
  ],
  "telegram": {
    "enabled": true,
    "bot_token": "YOUR_BOT_TOKEN",
    "chat_id": "YOUR_CHAT_ID"
  }
}
```

### Options

| Option | Default | Description |
|--------|---------|-------------|
| `warn_days` | 30 | Days before expiration to show warning |
| `crit_days` | 7 | Days before expiration to show critical |
| `timeout` | 10 | Connection timeout in seconds |
| `watch_interval` | 3600 | Interval for watch mode (seconds) |

### Endpoint Format

Each endpoint can be:
- Simple: `"example.com"` (port 443)
- Full: `{"host": "example.com", "port": 8443, "name": "My API"}`

## Output Examples

### Terminal Output

```
SSL Certificate Status
==================================================
✓ Friday Gateway (friday.bwortman.us)
  Expires: Mar 12 07:00:00 2027 GMT (365 days)

⚠ Friday UI (friday-ui.bwortman.us)
  Expires: Apr 10 12:00:00 2026 GMT (29 days)

✗ Old Service (old.example.com)
  Expires: Mar 01 00:00:00 2026 GMT (EXPIRED)

? Unreachable Service (down.example.com)
  Error: Connection refused

Summary: 1 OK | 1 Warning | 1 Critical | 1 Error
```

### JSON Output

```json
{
  "checked_at": "2026-03-12T07:00:00+00:00",
  "certificates": [
    {
      "host": "friday.bwortman.us",
      "port": 443,
      "issuer": "CN=Cloudflare Inc ECC CA-3,O=Cloudflare Inc,C=US",
      "subject": "CN=*.bwortman.us",
      "not_before": "Mar 12 00:00:00 2025 GMT",
      "not_after": "Mar 12 07:00:00 2027 GMT",
      "days_remaining": 365,
      "serial": "0ABC123...",
      "san": ["*.bwortman.us", "bwortman.us"],
      "status": "ok",
      "error": null,
      "display_name": "Friday Gateway"
    }
  ]
}
```

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | All certificates OK |
| 1 | At least one warning |
| 2 | At least one critical/expired |
| 3 | At least one error (unreachable) |

Use in CI/CD pipelines:

```bash
ssl-cert-monitor check --json > /tmp/certs.json
if [ $? -eq 2 ]; then
  echo "CRITICAL: Certificates expiring soon!"
  exit 1
fi
```

## Telegram Alerts

Configure Telegram notifications to get alerts when certificates are expiring:

1. Create a bot via [@BotFather](https://t.me/BotFather)
2. Get your chat ID (message [@userinfobot](https://t.me/userinfobot))
3. Add to config:

```json
{
  "telegram": {
    "enabled": true,
    "bot_token": "123456:ABC-DEF...",
    "chat_id": "12345678"
  }
}
```

Alerts are sent automatically when running `check` (unless `--no-notify` is passed).

## Use Cases

### Daily Cron Check

```bash
# Check daily at 9am, alert on problems
0 9 * * * /home/user/bin/ssl-cert-monitor check --notify
```

### Integration with Monitoring Systems

```bash
# Output JSON for processing
ssl-cert-monitor check --json | jq '.certificates[] | select(.status != "ok")'
```

### Pre-deployment Validation

```bash
# Check before deploying
if ! ssl-cert-monitor check; then
  echo "Certificate issues detected, aborting deployment"
  exit 1
fi
```

## Requirements

- Python 3.8+
- `openssl` CLI (for certificate parsing)

## License

MIT

## Author

Built by Friday 🐱 for the nightly build series.
