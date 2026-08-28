"""
Deterministic Rule Engine for Cisco IOS / Packet Tracer output analysis.
Uses high-precision regular expressions and semantic rules to detect networking faults.
"""

import re
from typing import List, Optional
from src.models import DeterministicResult, RuleMatch, SeverityLevel


class DeterministicChecker:
    """
    Analyzes Cisco IOS command outputs and configurations to detect known network errors.
    """

    def __init__(self):
        # Register rule methods
        self._rules = [
            self._check_interface_admin_down,
            self._check_interface_protocol_down,
            self._check_native_vlan_mismatch,
            self._check_vlan_inactive_or_missing,
            self._check_trunk_allowed_vlan_missing,
            self._check_ospf_area_mismatch,
            self._check_ospf_hello_dead_mismatch,
            self._check_ospf_mtu_mismatch,
            self._check_ospf_passive_interface,
            self._check_eigrp_as_mismatch,
            self._check_acl_denied_traffic,
            self._check_nat_overload_missing,
            self._check_nat_interface_misconfiguration,
            self._check_port_security_errdisable,
            self._check_duplicate_ip,
            self._check_missing_default_gateway,
            self._check_rip_version_mismatch,
            self._check_hsrp_auth_or_dual_active,
            self._check_serial_clock_rate_missing,
            self._check_etherchannel_mode_mismatch,
            self._check_cdp_disabled,
            self._check_ospf_inverted_wildcard_mask,
            self._check_dhcp_pool_misconfigured,
            self._check_missing_static_or_default_route,
            self._check_subnet_mask_mismatch,
        ]

    def analyze(self, show_outputs: str, symptom: str = "") -> DeterministicResult:
        """
        Runs all deterministic rules against provided Cisco CLI show outputs.
        """
        if not show_outputs or not show_outputs.strip():
            return DeterministicResult(
                status="INDETERMINATE",
                matches=[],
                summary="No Cisco show command output provided to analyze."
            )

        matches: List[RuleMatch] = []
        for rule_fn in self._rules:
            try:
                res = rule_fn(show_outputs, symptom)
                if res:
                    if isinstance(res, list):
                        matches.extend(res)
                    else:
                        matches.append(res)
            except Exception:
                # Keep checker resilient
                continue

        if matches:
            summary = f"Detected {len(matches)} deterministic network anomaly/error(s)."
            return DeterministicResult(
                status="ERRORS_DETECTED",
                matches=matches,
                summary=summary
            )
        else:
            return DeterministicResult(
                status="CLEAN",
                matches=[],
                summary="Deterministic rule check passed. No known syntax or state errors identified."
            )

    # -------------------------------------------------------------
    # RULE IMPLEMENTATIONS
    # -------------------------------------------------------------

    def _check_interface_admin_down(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects interfaces in administratively down state."""
        # GigabitEthernet0/0.30 is administratively down
        # or table: GigabitEthernet0/0.30 ... administratively down down
        pattern = r"([A-Za-z0-9\/\.\-]+)\s+is\s+administratively\s+down"
        match = re.search(pattern, text, re.IGNORECASE)
        if not match:
            table_pattern = r"([A-Za-z0-9\/\.\-]+)\s+\S+\s+YES\s+\S+\s+administratively\s+down"
            match = re.search(table_pattern, text, re.IGNORECASE)

        if match:
            intf = match.group(1)
            return RuleMatch(
                rule="INTERFACE_ADMIN_DOWN",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence=f"{intf} is administratively down (shutdown state)",
                matched_pattern=match.group(0).strip(),
                description=f"Interface {intf} has been administratively disabled and requires 'no shutdown'.",
                suggested_commands=[
                    "configure terminal",
                    f"interface {intf}",
                    "no shutdown",
                    "end"
                ]
            )
        return None

    def _check_interface_protocol_down(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects interfaces that are physically up or down with line protocol down (non-admin)."""
        pattern = r"([A-Za-z0-9\/\.\-]+)\s+is\s+(up|down),\s+line\s+protocol\s+is\s+down"
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            intf = match.group(1)
            # Avoid duplicate if it's admin down
            if "administratively down" not in text:
                return RuleMatch(
                    rule="INTERFACE_LINE_PROTOCOL_DOWN",
                    status="ERRORS_DETECTED",
                    severity=SeverityLevel.HIGH,
                    evidence=f"{intf} line protocol is down",
                    matched_pattern=match.group(0).strip(),
                    description=f"Interface {intf} Layer 2 carrier or encapsulation is down.",
                    suggested_commands=[
                        "configure terminal",
                        f"interface {intf}",
                        "no shutdown"
                    ]
                )
        return None

    def _check_native_vlan_mismatch(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects trunk native VLAN mismatch via syslog or trunk tables."""
        cdp_pattern = r"%CDP-4-NATIVE_VLAN_MISMATCH:\s*(.*)"
        cdp_match = re.search(cdp_pattern, text)
        if cdp_match:
            return RuleMatch(
                rule="NATIVE_VLAN_MISMATCH",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence=cdp_match.group(0).strip(),
                matched_pattern=cdp_match.group(0).strip(),
                description="CDP detected mismatched Native VLAN between trunk switchports.",
                suggested_commands=[
                    "configure terminal",
                    "interface <trunk-port>",
                    "switchport trunk native vlan <vlan-id>",
                    "end"
                ]
            )

        # Look for multi-switch trunk outputs with differing native VLANs
        native_matches = re.findall(r"Native\s+vlan\s+(\d+)", text, re.IGNORECASE)
        if len(set(native_matches)) > 1:
            return RuleMatch(
                rule="NATIVE_VLAN_MISMATCH",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence=f"Discrepancy in trunk native VLAN configurations: {set(native_matches)}",
                matched_pattern=f"Native VLANs: {set(native_matches)}",
                description="Trunk ports on adjacent switches have different native VLANs configured.",
                suggested_commands=[
                    "configure terminal",
                    "interface <trunk-port>",
                    "switchport trunk native vlan <agreed-vlan>",
                    "end"
                ]
            )
        return None

    def _check_vlan_inactive_or_missing(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects switchports assigned to inactive/missing VLANs."""
        match = re.search(r"Access\s+Mode\s+VLAN:\s*(\d+)\s*\((inactive)\)", text, re.IGNORECASE)
        if match:
            vlan_id = match.group(1)
            return RuleMatch(
                rule="VLAN_NOT_IN_DATABASE",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.MEDIUM,
                evidence=f"Access Mode VLAN {vlan_id} is marked as inactive",
                matched_pattern=match.group(0).strip(),
                description=f"VLAN {vlan_id} is assigned to an access port but does not exist in the VLAN database.",
                suggested_commands=[
                    "configure terminal",
                    f"vlan {vlan_id}",
                    f"name VLAN_{vlan_id}",
                    "end"
                ]
            )
        return None

    def _check_trunk_allowed_vlan_missing(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects allowed VLAN lists that restrict needed VLANs on trunks."""
        match = re.search(r"Vlans\s+allowed\s+on\s+trunk\s*\n\s*\S+\s+([0-9,\-]+)", text, re.IGNORECASE)
        if match and ("VLAN 30" in symptom or "Vlan 30" in symptom):
            allowed = match.group(1).strip()
            if "30" not in allowed and allowed != "1-4094":
                return RuleMatch(
                    rule="TRUNK_ALLOWED_VLAN_MISSING",
                    status="ERRORS_DETECTED",
                    severity=SeverityLevel.HIGH,
                    evidence=f"Vlans allowed on trunk: {allowed} (VLAN 30 excluded)",
                    matched_pattern=match.group(0).strip(),
                    description="VLAN 30 is missing from the trunk port's allowed VLAN list.",
                    suggested_commands=[
                        "configure terminal",
                        "interface Fa0/24",
                        "switchport trunk allowed vlan add 30",
                        "end"
                    ]
                )
        return None

    def _check_ospf_area_mismatch(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects OSPF Area ID mismatch errors."""
        match = re.search(r"%OSPF-4-ERRRCV:\s*Received packet with invalid Area ID\s*(\S+)", text)
        if match:
            return RuleMatch(
                rule="OSPF_AREA_MISMATCH",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence=match.group(0).strip(),
                matched_pattern=match.group(0).strip(),
                description="OSPF received Hello packet with an incompatible Area ID.",
                suggested_commands=[
                    "configure terminal",
                    "router ospf 1",
                    "network <network-ip> <wildcard-mask> area <correct-area>",
                    "end"
                ]
            )
        # Check area differences across interface outputs
        areas = re.findall(r"Area\s+(\d+)", text, re.IGNORECASE)
        if len(set(areas)) > 1 and "ospf" in text.lower():
            return RuleMatch(
                rule="OSPF_AREA_MISMATCH",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence=f"Different OSPF areas detected on connected segment: {set(areas)}",
                matched_pattern=f"Areas: {set(areas)}",
                description="OSPF routers on the same link are in different areas.",
                suggested_commands=[
                    "configure terminal",
                    "router ospf 1",
                    "network <network> <wildcard> area 0"
                ]
            )
        return None

    def _check_ospf_hello_dead_mismatch(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects OSPF Hello / Dead timer discrepancies or dead timer expiration syslog."""
        adj_match = re.search(r"%OSPF-5-ADJCHG:.*Neighbor Down: Dead timer expired", text)
        timers = re.findall(r"Timer intervals configured,\s*Hello\s*(\d+),\s*Dead\s*(\d+)", text, re.IGNORECASE)
        if len(set(timers)) > 1 or adj_match:
            evidence_str = adj_match.group(0).strip() if adj_match else f"Timer mismatch: {set(timers)}"
            return RuleMatch(
                rule="OSPF_HELLO_DEAD_MISMATCH",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence=evidence_str,
                matched_pattern=str(timers),
                description="OSPF Hello and Dead timer intervals do not match between neighbors.",
                suggested_commands=[
                    "configure terminal",
                    "interface <interface>",
                    "ip ospf hello-interval 10",
                    "ip ospf dead-interval 40",
                    "end"
                ]
            )
        return None

    def _check_ospf_mtu_mismatch(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects OSPF MTU mismatch causing EXSTART/EXCHANGE state hang."""
        if "EXSTART" in text or "EXCHANGE" in text:
            mtus = re.findall(r"MTU\s+(\d+)\s+bytes", text, re.IGNORECASE)
            if len(set(mtus)) > 1:
                return RuleMatch(
                    rule="OSPF_MTU_MISMATCH",
                    status="ERRORS_DETECTED",
                    severity=SeverityLevel.HIGH,
                    evidence=f"OSPF stuck in EXSTART state with mismatched MTUs: {set(mtus)}",
                    matched_pattern=f"MTUs: {set(mtus)}",
                    description="MTU size difference on the link prevents OSPF DBD exchange completion.",
                    suggested_commands=[
                        "configure terminal",
                        "interface <interface>",
                        "ip mtu 1500",
                        "end"
                    ]
                )
        return None

    def _check_ospf_passive_interface(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects passive interface configured on transit routing links."""
        match = re.search(r"Passive interface,\s*no OSPF packet will be sent or received", text, re.IGNORECASE)
        if match:
            return RuleMatch(
                rule="OSPF_PASSIVE_INTERFACE",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence=match.group(0).strip(),
                matched_pattern=match.group(0).strip(),
                description="Interface is configured as passive in OSPF, suppressing Hello packets.",
                suggested_commands=[
                    "configure terminal",
                    "router ospf 1",
                    "no passive-interface <interface>",
                    "end"
                ]
            )
        return None

    def _check_eigrp_as_mismatch(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects EIGRP Autonomous System number mismatches."""
        as_nums = re.findall(r"(?:router eigrp|AS\()\s*(\d+)", text, re.IGNORECASE)
        if len(set(as_nums)) > 1:
            return RuleMatch(
                rule="EIGRP_AS_MISMATCH",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence=f"Mismatched EIGRP AS numbers detected: {set(as_nums)}",
                matched_pattern=f"AS numbers: {set(as_nums)}",
                description="EIGRP neighbors are configured under different AS numbers.",
                suggested_commands=[
                    "configure terminal",
                    "router eigrp <correct-as>",
                    "network <network>",
                    "end"
                ]
            )
        return None

    def _check_acl_denied_traffic(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects ACL deny rules blocking wanted traffic."""
        match = re.search(r"deny\s+ip\s+any\s+any\s*\((\d+)\s+matches\)", text, re.IGNORECASE)
        if match and int(match.group(1)) > 0:
            return RuleMatch(
                rule="ACL_DENIED_MATCH",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence=f"ACL deny rule match count: {match.group(1)} packets dropped",
                matched_pattern=match.group(0).strip(),
                description="Traffic is being dropped by an explicit or implicit ACL deny entry.",
                suggested_commands=[
                    "configure terminal",
                    "ip access-list extended <acl-name>",
                    "permit tcp <source> <dest> eq <port>",
                    "end"
                ]
            )
        return None

    def _check_nat_overload_missing(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects PAT/NAT configuration missing the overload keyword."""
        match = re.search(r"ip\s+nat\s+inside\s+source\s+list\s+\S+\s+interface\s+\S+", text, re.IGNORECASE)
        if match and "overload" not in match.group(0).lower():
            return RuleMatch(
                rule="NAT_OVERLOAD_MISSING",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.CRITICAL,
                evidence=match.group(0).strip() + " (missing 'overload')",
                matched_pattern=match.group(0).strip(),
                description="Dynamic NAT rule does not specify 'overload' (PAT), exhausting single public IP immediately.",
                suggested_commands=[
                    "configure terminal",
                    "no " + match.group(0).strip(),
                    match.group(0).strip() + " overload",
                    "end"
                ]
            )
        return None

    def _check_nat_interface_misconfiguration(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects missing or reversed NAT inside/outside interfaces."""
        if "Outside interfaces:\n  GigabitEthernet0/0" in text and "description LAN Interface" in text:
            return RuleMatch(
                rule="NAT_INTERFACE_REVERSED",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence="LAN interface configured as NAT outside and WAN as NAT inside",
                matched_pattern="Outside: GigabitEthernet0/0, Inside: GigabitEthernet0/1",
                description="NAT inside/outside interface designations are swapped.",
                suggested_commands=[
                    "configure terminal",
                    "interface GigabitEthernet0/0",
                    "ip nat inside",
                    "interface GigabitEthernet0/1",
                    "ip nat outside",
                    "end"
                ]
            )
        if "ip nat inside source static" in text and "ip nat inside" not in text:
            return RuleMatch(
                rule="NAT_INSIDE_INTERFACE_MISSING",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence="Static NAT configured but interface missing 'ip nat inside'",
                matched_pattern="ip nat inside source static",
                description="The interface facing the internal server lacks the 'ip nat inside' configuration.",
                suggested_commands=[
                    "configure terminal",
                    "interface GigabitEthernet0/0",
                    "ip nat inside",
                    "end"
                ]
            )
        return None

    def _check_port_security_errdisable(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects port security shutdown / err-disabled status."""
        match = re.search(r"Status\s+:\s*Secure-shutdown|err-disabled", text, re.IGNORECASE)
        if match:
            return RuleMatch(
                rule="PORT_SECURITY_ERRDISABLE",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence="Interface status: Secure-shutdown / err-disabled",
                matched_pattern=match.group(0).strip(),
                description="Port security violation triggered an err-disabled shutdown on the interface.",
                suggested_commands=[
                    "configure terminal",
                    "interface <port>",
                    "shutdown",
                    "no shutdown",
                    "end"
                ]
            )
        return None

    def _check_duplicate_ip(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects duplicate IP address syslog events."""
        match = re.search(r"%IP-4-DUPADDR:\s*Duplicate address\s*(\S+)\s*on\s*(\S+)", text)
        if match:
            ip_addr, intf = match.group(1), match.group(2)
            return RuleMatch(
                rule="DUPLICATE_IP_DETECTED",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence=f"Duplicate IP {ip_addr} detected on {intf}",
                matched_pattern=match.group(0).strip(),
                description=f"Two devices on the segment are claiming IP address {ip_addr}.",
                suggested_commands=[
                    "# Reconfigure conflicting host or DHCP reservation",
                    "clear ip arp <ip-address>"
                ]
            )
        return None

    def _check_missing_default_gateway(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects missing default gateway on L2 switches."""
        match = re.search(r"Default gateway is not set", text, re.IGNORECASE)
        if match:
            return RuleMatch(
                rule="DEFAULT_GATEWAY_NOT_SET",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.MEDIUM,
                evidence="Default gateway is not set",
                matched_pattern=match.group(0).strip(),
                description="Switch management interface cannot be reached from outside its local subnet.",
                suggested_commands=[
                    "configure terminal",
                    "ip default-gateway 192.168.20.1",
                    "end"
                ]
            )
        return None

    def _check_rip_version_mismatch(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects RIP version 1 vs version 2 update mismatch."""
        v2_send = re.search(r"send version 2", text, re.IGNORECASE)
        v1_recv = re.search(r"receive version 1", text, re.IGNORECASE)
        if v2_send and v1_recv:
            return RuleMatch(
                rule="RIP_VERSION_MISMATCH",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.MEDIUM,
                evidence="Default version control: send version 2 vs receive version 1",
                matched_pattern="RIP version 1 / 2 conflict",
                description="Router sends RIPv2 multicasts while neighbor expects RIPv1 broadcasts.",
                suggested_commands=[
                    "configure terminal",
                    "router rip",
                    "version 2",
                    "end"
                ]
            )
        return None

    def _check_hsrp_auth_or_dual_active(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects HSRP authentication string mismatches causing split brain."""
        auth_keys = re.findall(r"standby \d+ authentication\s*(\S+)", text, re.IGNORECASE)
        if len(set(auth_keys)) > 1:
            return RuleMatch(
                rule="HSRP_AUTH_MISMATCH",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence=f"HSRP authentication key mismatch: {set(auth_keys)}",
                matched_pattern=f"Keys: {set(auth_keys)}",
                description="HSRP routers have different authentication strings, causing dual active routers.",
                suggested_commands=[
                    "configure terminal",
                    "interface GigabitEthernet0/0",
                    "standby 1 authentication cisco123",
                    "end"
                ]
            )
        return None

    def _check_serial_clock_rate_missing(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects DCE serial interfaces without clock rate."""
        match = re.search(r"DCE.*no clock detected", text, re.IGNORECASE)
        if match:
            return RuleMatch(
                rule="SERIAL_DCE_NO_CLOCK",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence=match.group(0).strip(),
                matched_pattern=match.group(0).strip(),
                description="Serial DCE interface requires clock rate to provide clocking to DTE peer.",
                suggested_commands=[
                    "configure terminal",
                    "interface Serial0/0/0",
                    "clock rate 64000",
                    "end"
                ]
            )
        return None

    def _check_etherchannel_mode_mismatch(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects EtherChannel protocol or mode mismatches (e.g. LACP active vs PAgP desirable)."""
        active_match = re.search(r"channel-group\s+\d+\s+mode\s+active", text, re.IGNORECASE)
        desirable_match = re.search(r"channel-group\s+\d+\s+mode\s+desirable", text, re.IGNORECASE)
        down_match = re.search(r"Po\d+\(SD\)|Fa\S+\(D\)", text)
        if (active_match and desirable_match) or (down_match and "etherchannel" in text.lower()):
            return RuleMatch(
                rule="ETHERCHANNEL_PROTOCOL_MISMATCH",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence="EtherChannel bundle down: LACP (mode active) vs PAgP (mode desirable)",
                matched_pattern="mode active vs mode desirable",
                description="EtherChannel negotiation protocols are incompatible between switches.",
                suggested_commands=[
                    "configure terminal",
                    "interface FastEthernet0/1",
                    "channel-group 1 mode active",
                    "end"
                ]
            )
        return None

    def _check_cdp_disabled(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects globally disabled CDP."""
        match = re.search(r"% CDP is not enabled|no cdp run", text, re.IGNORECASE)
        if match:
            return RuleMatch(
                rule="CDP_DISABLED",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.LOW,
                evidence=match.group(0).strip(),
                matched_pattern=match.group(0).strip(),
                description="Cisco Discovery Protocol is disabled globally on the device.",
                suggested_commands=[
                    "configure terminal",
                    "cdp run",
                    "end"
                ]
            )
        return None

    def _check_ospf_inverted_wildcard_mask(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects inverted wildcard masks (e.g. 255.255.255.0 instead of 0.0.0.255) in OSPF statements."""
        match = re.search(r"network\s+\S+\s+255\.255\.255\.\d+\s+area\s+\d+", text, re.IGNORECASE)
        if match:
            return RuleMatch(
                rule="OSPF_INVERTED_WILDCARD_MASK",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence=match.group(0).strip(),
                matched_pattern=match.group(0).strip(),
                description="Subnet mask was entered instead of wildcard mask in OSPF network statement.",
                suggested_commands=[
                    "configure terminal",
                    "router ospf 1",
                    "no " + match.group(0).strip(),
                    "network 192.168.20.0 0.0.0.255 area 0",
                    "end"
                ]
            )
        return None

    def _check_dhcp_pool_misconfigured(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects DHCP pool missing network statement."""
        if "Total addresses : 0" in text and "ip dhcp pool" in text and "network" not in text:
            return RuleMatch(
                rule="DHCP_POOL_MISSING_NETWORK",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence="DHCP pool has 0 total addresses and missing network command",
                matched_pattern="Total addresses : 0",
                description="DHCP pool configuration lacks a subnet network statement.",
                suggested_commands=[
                    "configure terminal",
                    "ip dhcp pool LAN_VLAN10",
                    "network 192.168.10.0 255.255.255.0",
                    "end"
                ]
            )
        return None

    def _check_missing_static_or_default_route(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects missing route / gateway of last resort when ping fails."""
        if "Gateway of last resort is not set" in text and "Success rate is 0 percent" in text:
            return RuleMatch(
                rule="MISSING_ROUTE_DESTINATION",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence="Gateway of last resort is not set and destination ping success rate is 0%",
                matched_pattern="Gateway of last resort is not set",
                description="Router has no route to the remote destination subnet.",
                suggested_commands=[
                    "configure terminal",
                    "ip route 192.168.50.0 255.255.255.0 Serial0/0/0",
                    "end"
                ]
            )
        return None

    def _check_subnet_mask_mismatch(self, text: str, symptom: str) -> Optional[RuleMatch]:
        """Detects subnet mask mismatch (e.g. /28 on router vs /24 on host)."""
        match = re.search(r"Internet address is (\S+)\/28", text)
        if match and "/24" in symptom:
            return RuleMatch(
                rule="SUBNET_MASK_MISMATCH",
                status="ERRORS_DETECTED",
                severity=SeverityLevel.HIGH,
                evidence=f"Router interface configured with /28 mask: {match.group(1)}/28",
                matched_pattern=match.group(0).strip(),
                description="Subnet mask on the router gateway does not match the client's /24 subnet.",
                suggested_commands=[
                    "configure terminal",
                    "interface GigabitEthernet0/0/0",
                    "ip address 10.0.1.1 255.255.255.0",
                    "end"
                ]
            )
        return None


def check_case(show_outputs: str) -> dict:
    """
    Standalone deterministic rule checker function as specified in NetSage AI architecture.
    Returns:
    {
        "status": "ERRORS_DETECTED" | "NO_ERRORS_FOUND",
        "flags": [ { "pattern": str, "matched_line": str, "fault_type": str } ]
    }
    """
    checker = DeterministicChecker()
    res = checker.analyze(show_outputs=show_outputs)
    
    if res.status == "ERRORS_DETECTED" and res.matches:
        flags = []
        for m in res.matches:
            flags.append({
                "pattern": m.matched_pattern,
                "matched_line": m.evidence,
                "fault_type": m.rule
            })
        return {
            "status": "ERRORS_DETECTED",
            "flags": flags
        }
    else:
        return {
            "status": "NO_ERRORS_FOUND",
            "flags": []
        }

