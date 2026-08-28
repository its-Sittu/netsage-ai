"""
Unit tests for the Deterministic Rule Engine (src/checker.py).
"""

import pytest
from src.checker import DeterministicChecker
from src.models import SeverityLevel


@pytest.fixture
def checker():
    return DeterministicChecker()


def test_admin_down_detection(checker):
    output = """
    R1# show interfaces GigabitEthernet0/0.30
    GigabitEthernet0/0.30 is administratively down, line protocol is down
      Internet address is 192.168.30.1/24
    """
    res = checker.analyze(output, symptom="PC1 cannot reach Server1")
    assert res.status == "ERRORS_DETECTED"
    assert any(m.rule == "INTERFACE_ADMIN_DOWN" for m in res.matches)
    match = [m for m in res.matches if m.rule == "INTERFACE_ADMIN_DOWN"][0]
    assert match.severity == SeverityLevel.HIGH
    assert "GigabitEthernet0/0.30" in match.evidence


def test_native_vlan_mismatch_detection(checker):
    output = """
    %CDP-4-NATIVE_VLAN_MISMATCH: Native VLAN mismatch discovered on FastEthernet0/24 (1), with Switch2 FastEthernet0/24 (99).
    """
    res = checker.analyze(output, symptom="VLAN traffic leaking")
    assert res.status == "ERRORS_DETECTED"
    assert any(m.rule == "NATIVE_VLAN_MISMATCH" for m in res.matches)


def test_vlan_inactive_detection(checker):
    output = """
    SW1# show interfaces FastEthernet0/5 switchport
    Name: Fa0/5
    Switchport: Enabled
    Access Mode VLAN: 20 (inactive)
    """
    res = checker.analyze(output, symptom="Host has no connectivity")
    assert res.status == "ERRORS_DETECTED"
    assert any(m.rule == "VLAN_NOT_IN_DATABASE" for m in res.matches)


def test_acl_denied_traffic_detection(checker):
    output = """
    Extended IP access list FILTER_IN
        10 permit tcp 192.168.10.0 0.0.0.255 host 192.168.30.100 eq 443
        20 permit icmp any any (4 matches)
        30 deny ip any any (128 matches)
    """
    res = checker.analyze(output, symptom="Cannot reach server")
    assert res.status == "ERRORS_DETECTED"
    assert any(m.rule == "ACL_DENIED_MATCH" for m in res.matches)


def test_nat_overload_missing(checker):
    output = """
    ip nat inside source list 1 interface GigabitEthernet0/1
    ip access-list standard 1
     permit 192.168.1.0 0.0.0.255
    """
    res = checker.analyze(output, symptom="Internal hosts cannot reach internet")
    assert res.status == "ERRORS_DETECTED"
    assert any(m.rule == "NAT_OVERLOAD_MISSING" for m in res.matches)


def test_ospf_timer_mismatch(checker):
    output = """
    R1: Timer intervals configured, Hello 10, Dead 40
    R2: Timer intervals configured, Hello 30, Dead 120
    """
    res = checker.analyze(output, symptom="OSPF neighbor down")
    assert res.status == "ERRORS_DETECTED"
    assert any(m.rule == "OSPF_HELLO_DEAD_MISMATCH" for m in res.matches)


def test_serial_clock_rate_missing(checker):
    output = """
    R1# show controllers serial 0/0/0
    Interface Serial0/0/0
    Hardware is PowerQUICC MPC860
    DCE V.35, no clock detected
    """
    res = checker.analyze(output, symptom="Serial link down")
    assert res.status == "ERRORS_DETECTED"
    assert any(m.rule == "SERIAL_DCE_NO_CLOCK" for m in res.matches)


def test_clean_output(checker):
    output = """
    GigabitEthernet0/0 is up, line protocol is up
      Internet address is 10.0.0.1/24
    """
    res = checker.analyze(output, symptom="Normal operation")
    assert res.status == "CLEAN"
    assert len(res.matches) == 0


def test_empty_output(checker):
    res = checker.analyze("", symptom="")
    assert res.status == "INDETERMINATE"
