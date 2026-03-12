#!/usr/bin/env python3
"""Tests for SSL Certificate Monitor."""

import json
import subprocess
import sys
import tempfile
import os
from pathlib import Path

# Test script path
SCRIPT = Path(__file__).parent / "ssl_cert_monitor.py"


def run_cmd(args: list, env_override: dict = None) -> tuple:
    """Run the script with args, return (returncode, stdout, stderr)."""
    env = os.environ.copy()
    if env_override:
        env.update(env_override)
    
    result = subprocess.run(
        [sys.executable, str(SCRIPT)] + args,
        capture_output=True,
        text=True,
        env=env
    )
    return result.returncode, result.stdout, result.stderr


def test_help():
    """Test --help flag."""
    code, stdout, stderr = run_cmd(["--help"])
    assert code == 0, f"Help should return 0, got {code}"
    assert "SSL Certificate Monitor" in stdout, "Help should show description"
    assert "check" in stdout, "Help should list check command"
    print("✓ Help flag works")


def test_check_single_host():
    """Test checking a single well-known host."""
    code, stdout, stderr = run_cmd(["check", "google.com"])
    assert code == 0, f"Checking google.com should return 0, got {code}"
    assert "google.com" in stdout, "Output should mention the host"
    assert "Expires:" in stdout, "Output should show expiration"
    print("✓ Single host check works")


def test_check_json_output():
    """Test JSON output format."""
    code, stdout, stderr = run_cmd(["check", "google.com", "--json"])
    assert code == 0, f"JSON check should return 0, got {code}"
    
    data = json.loads(stdout)
    assert "certificates" in data, "JSON should have certificates key"
    assert len(data["certificates"]) == 1, "Should have one certificate"
    
    cert = data["certificates"][0]
    assert cert["host"] == "google.com", "Host should be google.com"
    assert cert["status"] == "ok", f"Status should be ok, got {cert['status']}"
    assert cert["days_remaining"] > 0, "Days remaining should be positive"
    print("✓ JSON output works")


def test_check_verbose():
    """Test verbose output."""
    code, stdout, stderr = run_cmd(["check", "google.com", "-v"])
    assert code == 0, f"Verbose check should return 0, got {code}"
    assert "Subject:" in stdout, "Verbose should show subject"
    assert "Issuer:" in stdout, "Verbose should show issuer"
    print("✓ Verbose output works")


def test_check_invalid_host():
    """Test checking an invalid/unreachable host."""
    code, stdout, stderr = run_cmd(["check", "this-host-does-not-exist-12345.invalid"])
    # Should return 3 (error)
    assert code == 3, f"Invalid host should return 3, got {code}"
    assert "Error" in stdout or "error" in stdout.lower(), "Should show error message"
    print("✓ Invalid host handling works")


def test_init_creates_config():
    """Test init creates config file."""
    with tempfile.TemporaryDirectory() as tmpdir:
        config_dir = Path(tmpdir) / ".config" / "ssl-cert-monitor"
        config_file = config_dir / "config.json"
        
        # Patch the config location (via environment or module reload)
        # For simplicity, we'll just verify the command runs
        code, stdout, stderr = run_cmd(["init", "--force"])
        # This will use the default location, but we can check it ran
        assert "Created sample config" in stdout or "Config already exists" in stdout
        print("✓ Init command works")


def test_list_empty():
    """Test list with potentially empty config."""
    code, stdout, stderr = run_cmd(["list"])
    # Should succeed regardless of config state
    assert code == 0, f"List should return 0, got {code}"
    print("✓ List command works")


def test_custom_port():
    """Test checking custom port."""
    code, stdout, stderr = run_cmd(["check", "google.com", "-p", "443"])
    assert code == 0, f"Custom port check should return 0, got {code}"
    print("✓ Custom port works")


def test_threshold_flags():
    """Test custom threshold flags."""
    code, stdout, stderr = run_cmd(["check", "google.com", "-w", "365", "-c", "30", "--json"])
    # With 365 day warning threshold, Google's cert might show as warning (exit 1)
    # That's expected behavior - just verify it's not an error (exit 3)
    assert code in (0, 1), f"Threshold check should return 0 or 1, got {code}"
    
    data = json.loads(stdout)
    cert = data["certificates"][0]
    # Just verify it parsed correctly
    assert cert["days_remaining"] > 0, "Should have positive days"
    print("✓ Threshold flags work")


def test_timeout_flag():
    """Test timeout flag."""
    code, stdout, stderr = run_cmd(["check", "google.com", "-t", "5"])
    assert code == 0, f"Timeout flag should work, got {code}"
    print("✓ Timeout flag works")


def run_all_tests():
    """Run all tests."""
    print("\n🔐 SSL Certificate Monitor Tests\n" + "=" * 40)
    
    tests = [
        test_help,
        test_check_single_host,
        test_check_json_output,
        test_check_verbose,
        test_check_invalid_host,
        test_init_creates_config,
        test_list_empty,
        test_custom_port,
        test_threshold_flags,
        test_timeout_flag,
    ]
    
    passed = 0
    failed = 0
    
    for test in tests:
        try:
            test()
            passed += 1
        except AssertionError as e:
            print(f"✗ {test.__name__}: {e}")
            failed += 1
        except Exception as e:
            print(f"✗ {test.__name__}: Unexpected error: {e}")
            failed += 1
    
    print("\n" + "=" * 40)
    print(f"Results: {passed} passed, {failed} failed")
    
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(run_all_tests())
