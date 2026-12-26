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
