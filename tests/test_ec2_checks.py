from datetime import UTC, datetime, timedelta

import boto3
import pytest
from freezegun import freeze_time
from moto import mock_aws

from aws_audit.checks.ec2 import (
    check_old_snapshots,
    check_open_sgs,
    check_unattached_ebs,
    check_unused_eips,
)
from aws_audit.models import Finding, Severity

REGION = "us-east-1"
AZ = f"{REGION}a"


@pytest.fixture(autouse=True)
def aws_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    """Isolate tests from any local AWS credentials or profiles."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SECURITY_TOKEN", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    monkeypatch.delenv("AWS_PROFILE", raising=False)


def _create_ec2_client():
    return boto3.client("ec2", region_name=REGION)


def _launch_instance(ec2_client) -> str:
    resp = ec2_client.run_instances(
        ImageId="ami-12345678",
        MinCount=1,
        MaxCount=1,
        InstanceType="t3.micro",
        Placement={"AvailabilityZone": AZ},
    )
    return resp["Instances"][0]["InstanceId"]


# ---------------------------------------------------------------------------
# EBS volumes (check_unattached_ebs)
# ---------------------------------------------------------------------------


@mock_aws
def test_check_unattached_ebs_flags_only_unattached_volume() -> None:
    ec2 = _create_ec2_client()
    instance_id = _launch_instance(ec2)

    attached_vol = ec2.create_volume(
        AvailabilityZone=AZ, Size=10, VolumeType="gp3"
    )
    ec2.attach_volume(
        VolumeId=attached_vol["VolumeId"],
        InstanceId=instance_id,
        Device="/dev/sdf",
    )

    unattached_vol = ec2.create_volume(
        AvailabilityZone=AZ, Size=20, VolumeType="gp3"
    )

    findings = check_unattached_ebs(ec2, REGION)

    assert findings == [
        Finding(
            check="ebs",
            severity=Severity.LOW,
            region=REGION,
            resource_id=unattached_vol["VolumeId"],
            message="Unattached volume (20 GiB, gp3)",
        )
    ]


@mock_aws
def test_check_unattached_ebs_empty_returns_no_findings() -> None:
    ec2 = _create_ec2_client()

    assert check_unattached_ebs(ec2, REGION) == []


# ---------------------------------------------------------------------------
# Elastic IPs (check_unused_eips)
# ---------------------------------------------------------------------------


@mock_aws
def test_check_unused_eips_flags_only_unassociated_eip() -> None:
    ec2 = _create_ec2_client()
    instance_id = _launch_instance(ec2)

    used_eip = ec2.allocate_address(Domain="vpc")
    ec2.associate_address(
        InstanceId=instance_id, AllocationId=used_eip["AllocationId"]
    )

    unused_eip = ec2.allocate_address(Domain="vpc")

    findings = check_unused_eips(ec2, REGION)

    assert findings == [
        Finding(
            check="eip",
            severity=Severity.LOW,
            region=REGION,
            resource_id=unused_eip["AllocationId"],
            message=f"Unattached elastic IP ({unused_eip['PublicIp']})",
        )
    ]


@mock_aws
def test_check_unused_eips_empty_returns_no_findings() -> None:
    ec2 = _create_ec2_client()

    assert check_unused_eips(ec2, REGION) == []


# ---------------------------------------------------------------------------
# Snapshots (check_old_snapshots)
# ---------------------------------------------------------------------------


@mock_aws
def test_check_old_snapshots_flags_only_old_snapshot() -> None:
    ec2 = _create_ec2_client()
    vol = ec2.create_volume(AvailabilityZone=AZ, Size=50, VolumeType="gp3")

    with freeze_time(datetime.now(UTC) - timedelta(days=45)):
        old_snap = ec2.create_snapshot(
            VolumeId=vol["VolumeId"], Description="old snapshot"
        )

    ec2.create_snapshot(
        VolumeId=vol["VolumeId"], Description="recent snapshot"
    )

    findings = check_old_snapshots(ec2, REGION, max_age_days=30)

    assert findings == [
        Finding(
            check="snapshots",
            severity=Severity.LOW,
            region=REGION,
            resource_id=old_snap["SnapshotId"],
            message="Old snapshot (50 GiB)",
        )
    ]


@mock_aws
def test_check_old_snapshots_boundary_and_custom_age() -> None:
    ec2 = _create_ec2_client()
    vol = ec2.create_volume(AvailabilityZone=AZ, Size=15, VolumeType="gp3")
    reference_now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)

    with freeze_time(reference_now - timedelta(days=30)):
        exact_boundary_snap = ec2.create_snapshot(VolumeId=vol["VolumeId"])

    with freeze_time(reference_now - timedelta(days=29)):
        just_under_snap = ec2.create_snapshot(VolumeId=vol["VolumeId"])

    with freeze_time(reference_now - timedelta(days=10)):
        ten_day_snap = ec2.create_snapshot(VolumeId=vol["VolumeId"])

    with freeze_time(reference_now):
        findings_30d = check_old_snapshots(ec2, REGION, max_age_days=30)
        findings_7d = check_old_snapshots(ec2, REGION, max_age_days=7)

    assert [f.resource_id for f in findings_30d] == [
        exact_boundary_snap["SnapshotId"]
    ]
    assert {f.resource_id for f in findings_7d} == {
        exact_boundary_snap["SnapshotId"],
        just_under_snap["SnapshotId"],
        ten_day_snap["SnapshotId"],
    }


# ---------------------------------------------------------------------------
# Security Groups (check_open_sgs)
# ---------------------------------------------------------------------------


@mock_aws
def test_check_open_sgs_healthy_vs_open_sensitive_port() -> None:
    ec2 = _create_ec2_client()

    healthy_sg = ec2.create_security_group(
        GroupName="healthy-sg", Description="Restricted SSH and public HTTPS"
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=healthy_sg,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
            },
        ],
    )

    open_sg = ec2.create_security_group(
        GroupName="open-ssh-sg", Description="Public SSH"
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=open_sg,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )

    findings = check_open_sgs(ec2, REGION)

    assert findings == [
        Finding(
            check="sg",
            severity=Severity.HIGH,
            region=REGION,
            resource_id=open_sg,
            message="tcp port(s) 22 open to 0.0.0.0/0",
        )
    ]


@mock_aws
def test_check_open_sgs_port_range_0_to_100() -> None:
    ec2 = _create_ec2_client()
    sg_id = ec2.create_security_group(
        GroupName="range-0-100-sg", Description="Port range including SSH"
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 0,
                "ToPort": 100,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )

    findings = check_open_sgs(ec2, REGION)

    assert findings == [
        Finding(
            check="sg",
            severity=Severity.HIGH,
            region=REGION,
            resource_id=sg_id,
            message="tcp port(s) 22 open to 0.0.0.0/0",
        )
    ]


@mock_aws
def test_check_open_sgs_wide_port_range_multiple_sensitive_ports() -> None:
    ec2 = _create_ec2_client()
    sg_id = ec2.create_security_group(
        GroupName="wide-range-sg",
        Description="Range covering MySQL, RDP, and PostgreSQL",
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 3000,
                "ToPort": 6000,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )

    findings = check_open_sgs(ec2, REGION)

    assert findings == [
        Finding(
            check="sg",
            severity=Severity.HIGH,
            region=REGION,
            resource_id=sg_id,
            message="tcp port(s) 3306, 3389, 5432 open to 0.0.0.0/0",
        )
    ]


@mock_aws
def test_check_open_sgs_protocol_minus_one_all_traffic() -> None:
    ec2 = _create_ec2_client()
    sg_id = ec2.create_security_group(
        GroupName="all-traffic-sg", Description="All protocols open"
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                "IpProtocol": "-1",
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )

    findings = check_open_sgs(ec2, REGION)

    assert findings == [
        Finding(
            check="sg",
            severity=Severity.HIGH,
            region=REGION,
            resource_id=sg_id,
            message="ALL traffic open to 0.0.0.0/0",
        )
    ]


@mock_aws
def test_check_open_sgs_ipv6_and_dual_stack() -> None:
    ec2 = _create_ec2_client()
    sg_id = ec2.create_security_group(
        GroupName="dual-stack-pg-sg", Description="PostgreSQL open IPv4 + IPv6"
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 5432,
                "ToPort": 5432,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
            }
        ],
    )

    findings = check_open_sgs(ec2, REGION)

    assert findings == [
        Finding(
            check="sg",
            severity=Severity.HIGH,
            region=REGION,
            resource_id=sg_id,
            message="tcp port(s) 5432 open to 0.0.0.0/0",
        ),
        Finding(
            check="sg",
            severity=Severity.HIGH,
            region=REGION,
            resource_id=sg_id,
            message="tcp port(s) 5432 open to ::/0",
        ),
    ]


@mock_aws
def test_check_open_sgs_icmp_open_does_not_flag() -> None:
    ec2 = _create_ec2_client()
    sg_id = ec2.create_security_group(
        GroupName="icmp-sg", Description="Public ICMP"
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            {
                "IpProtocol": "icmp",
                "FromPort": -1,
                "ToPort": -1,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )

    assert check_open_sgs(ec2, REGION) == []
