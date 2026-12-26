import argparse
import json
import logging
import sys
from dataclasses import asdict

import boto3
from boto3.session import Config

from aws_audit.checks.ec2 import check_unattached_ebs
from aws_audit.models import Finding


def build_parser():
    parser = argparse.ArgumentParser(description="AWS Janitor")
    parser.add_argument("--profile", type=str, help="AWS profile to use", default=None)
    parser.add_argument(
        "--regions",
        type=str,
        help="List of regions separated by comma (or 'all' to fetch every enabled region on account)",
        default=None,
    )
    parser.add_argument(
        "--checks",
        type=str,
        help="It allows to only run specific checks",
        default="all",
    )
    parser.add_argument(
        "--snapshot-age",
        type=int,
        help="Minimum age to mark a snapshot as old",
        default=30,
    )
    parser.add_argument(
        "--format",
        choices=["table", "json"],
        type=str,
        help="Output format for final report in stdout",
        default="table",
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="If there are findings, exit with code 2",
    )
    parser.add_argument(
        "-v", "--verbose", help="Sets logging level to DEBUG", action="store_true"
    )
    args = parser.parse_args()
    return args


def configure_logging(verbose: bool) -> logging.Logger:
    logger = logging.getLogger(__name__)
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)s %(message)s")
    return logger


def resolve_regions(
    session: boto3.Session,
    regions_arg: str | None,
    boto_config: Config,
) -> list[str]:
    # Regions argument was not passed
    if regions_arg is None:
        if not session.region_name:
            raise ValueError(
                "No region found in AWS profile/environment. Pass --regions explicitly."
            )
        return [session.region_name]

    # All regions
    if regions_arg.strip().lower() == "all":
        bootstrap_region = session.region_name or "us-east-1"
        ec2 = session.client("ec2", region_name=bootstrap_region, config=boto_config)
        response = ec2.describe_regions()
        return [r["RegionName"] for r in response["Regions"]]

    # Comma-separated list or single value
    regions = [r.strip() for r in regions_arg.split(",") if r.strip()]
    if not regions:
        raise ValueError("--regions cannot be empty.")
    return regions


def main():
    args = build_parser()
    logger = configure_logging(args.verbose)

    boto_config = Config(
        connect_timeout=5,
        read_timeout=15,
        retries={"max_attempts": 3, "mode": "standard"},
    )

    session = boto3.Session(profile_name=args.profile)
    regions = resolve_regions(session, args.regions, boto_config)
    logger.debug("Target regions: %s", regions)

    all_findings: list[Finding] = []
    for region in regions:
        logger.debug("Checking EBS volumes in %s", region)
        ec2_client = session.client("ec2", region_name=region, config=boto_config)
        all_findings.extend(check_unattached_ebs(ec2_client, region))

    logger.info("Scan finished: %d finding(s) found", len(all_findings))
    print(json.dumps([asdict(f) for f in all_findings], indent=2))

    if args.fail_on_findings and all_findings:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

