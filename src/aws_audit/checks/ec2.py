from datetime import UTC, datetime, timedelta
from typing import Any

from aws_audit.models import Finding, Severity


def check_unattached_ebs(ec2_client: Any, region: str) -> list[Finding]:
    findings: list[Finding] = []
    paginator = ec2_client.get_paginator("describe_volumes")

    for page in paginator.paginate(
        Filters=[{"Name": "status", "Values": ["available"]}]
    ):
        for vol in page.get("Volumes", []):
            findings.append(
                Finding(
                    check="ebs",
                    severity=Severity.LOW,
                    region=region,
                    resource_id=vol["VolumeId"],
                    message=f"Unattached volume ({vol['Size']} GiB, {vol['VolumeType']})",
                )
            )

    return findings


def check_unused_eips(ec2_client: Any, region: str) -> list[Finding]:
    findings: list[Finding] = []
    addresses = ec2_client.describe_addresses()

    for addr in addresses.get("Addresses", []):
        if "AssociationId" not in addr:
            findings.append(
                Finding(
                    check="eip",
                    severity=Severity.LOW,
                    region=region,
                    resource_id=addr["AllocationId"],
                    message=f"Unattached elastic IP ({addr['PublicIp']})",
                )
            )
    return findings


def check_old_snapshots(
    ec2_client: Any, region: str, max_age_days: int = 30
) -> list[Finding]:
    findings: list[Finding] = []
    paginator = ec2_client.get_paginator("describe_snapshots")
    limit_date = datetime.now(UTC) - timedelta(days=max_age_days)

    for page in paginator.paginate(OwnerIds=["self"]):
        for snapshot in page.get("Snapshots", []):
            if snapshot["StartTime"] <= limit_date:
                findings.append(
                    Finding(
                        check="snapshots",
                        severity=Severity.LOW,
                        region=region,
                        resource_id=snapshot["SnapshotId"],
                        message=f"Old snapshot ({snapshot['VolumeSize']} GiB)",
                    )
                )
    return findings


SENSITIVE_PORTS = {22, 3389, 5432, 3306}


def _exposed_sensitive_ports(perm: dict[str, Any]) -> str | None:
    protocol = perm.get("IpProtocol")
    if protocol == "-1":
        return "ALL traffic"

    from_port = perm.get("FromPort")
    to_port = perm.get("ToPort")
    if from_port is None or to_port is None:
        return None

    matched = sorted(p for p in SENSITIVE_PORTS if from_port <= p <= to_port)
    if not matched:
        return None
    return f"{protocol} port(s) {', '.join(map(str, matched))}"


def check_open_sgs(ec2_client: Any, region: str) -> list[Finding]:
    findings: list[Finding] = []
    paginator = ec2_client.get_paginator("describe_security_groups")

    for page in paginator.paginate():
        for sg in page.get("SecurityGroups", []):
            for perm in sg.get("IpPermissions", []):
                exposed_ports = _exposed_sensitive_ports(perm)
                if not exposed_ports:
                    continue

                public_cidrs: list[str] = []
                if any(
                    r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", [])
                ):
                    public_cidrs.append("0.0.0.0/0")
                if any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", [])):
                    public_cidrs.append("::/0")

                for cidr in public_cidrs:
                    findings.append(
                        Finding(
                            check="sg",
                            severity=Severity.HIGH,
                            region=region,
                            resource_id=sg["GroupId"],
                            message=f"{exposed_ports} open to {cidr}",
                        )
                    )

    return findings
