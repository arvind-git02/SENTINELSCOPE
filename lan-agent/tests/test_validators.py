"""Unit tests for target, port, and authorization validation."""

import pytest

from sentinelscope.validators import (
    ValidationError,
    validate_authorization,
    validate_ports,
    validate_target,
)


def test_validate_single_private_and_loopback_ips():
    res1 = validate_target("127.0.0.1")
    assert res1.hosts == ["127.0.0.1"]
    assert res1.target_type == "single"

    res2 = validate_target("192.168.1.50")
    assert res2.hosts == ["192.168.1.50"]
    assert res2.target_type == "single"


def test_validate_cidr_and_range():
    cidr = validate_target("192.168.10.0/29")
    assert len(cidr.hosts) == 6
    assert cidr.hosts[0] == "192.168.10.1"
    assert cidr.target_type == "cidr"

    rng = validate_target("10.0.0.1-5")
    assert rng.hosts == ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"]
    assert rng.target_type == "range"


def test_rejects_public_unspecified_and_injection():
    with pytest.raises(ValidationError):
        validate_target("8.8.8.8")
    with pytest.raises(ValidationError):
        validate_target("0.0.0.0")
    with pytest.raises(ValidationError):
        validate_target("127.0.0.1; whoami")
    with pytest.raises(ValidationError):
        validate_target("192.168.1.0/16")  # exceeds MAX_CIDR_HOSTS


def test_validate_ports_profiles_and_custom():
    quick = validate_ports("quick")
    assert 80 in quick and 443 in quick

    custom = validate_ports("custom", "80, 443, 8000-8002, 80")
    assert custom == [80, 443, 8000, 8001, 8002]

    with pytest.raises(ValidationError):
        validate_ports("custom", "0")
    with pytest.raises(ValidationError):
        validate_ports("custom", "9000-8000")
    with pytest.raises(ValidationError):
        validate_ports("invalid_profile")


def test_validate_authorization():
    assert validate_authorization(True, "Lab Admin") == (True, "Lab Admin")
    with pytest.raises(ValidationError):
        validate_authorization(False, "Lab Admin")
