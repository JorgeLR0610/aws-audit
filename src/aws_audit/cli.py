import argparse
import functools
import logging
import sys

import boto3
from botocore.config import Config
from botocore.exceptions import (
    ClientError,
    NoCredentialsError,
    PartialCredentialsError,
    ProfileNotFound,
)

from aws_audit.checks.ec2 import (
    check_old_snapshots,
    check_open_sgs,
    check_unattached_ebs,
    check_unused_eips,
)
from aws_audit.formatters import format_findings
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
    logging.basicConfig(
        level=logging.WARNING,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    app_logger = logging.getLogger("aws_audit")
    app_logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    return logging.getLogger(__name__)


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


def resolve_checks(checks_arg: str, available: list[str]) -> list[str]:
    if checks_arg.strip().lower() == "all":
        return available

    selected = [c.strip().lower() for c in checks_arg.split(",") if c.strip()]
    invalid = [c for c in selected if c not in available]
    if invalid:
        raise ValueError(
            f"Unknown check(s): {', '.join(invalid)}. Valid options: {', '.join(available)}"
        )
    if not selected:
        raise ValueError("--checks cannot be empty.")
    return selected


def main() -> int:
    args = build_parser()
    logger = configure_logging(args.verbose)

    boto_config = Config(
        connect_timeout=5,
        read_timeout=15,
        retries={"max_attempts": 3, "mode": "standard"},
    )

    ec2_checks = {
        "ebs": check_unattached_ebs,
        "eip": check_unused_eips,
        "sg": check_open_sgs,
        "snapshots": functools.partial(
            check_old_snapshots, max_age_days=args.snapshot_age
        ),
    }

    try:
        if args.snapshot_age <= 0:
            raise ValueError("--snapshot-age must be greater than 0.")

        session = boto3.Session(profile_name=args.profile)
        regions = resolve_regions(session, args.regions, boto_config)
        selected_checks = resolve_checks(args.checks, list(ec2_checks.keys()))
    except (
        ValueError,
        ProfileNotFound,
        NoCredentialsError,
        PartialCredentialsError,
    ) as exc:
        logger.error("Configuration error: %s", exc)
        return 1
    except ClientError as exc:
        logger.error("AWS error during startup: %s", exc.response["Error"]["Message"])
        return 1

    logger.debug("Target regions: %s", regions)
    logger.debug("Target checks: %s", selected_checks)

    all_findings: list[Finding] = []
    for region in regions:
        ec2_client = session.client("ec2", region_name=region, config=boto_config)
        for check_name in selected_checks:
            logger.debug("Running check '%s' in %s", check_name, region)
            try:
                check_fn = ec2_checks[check_name]
                all_findings.extend(check_fn(ec2_client, region))
            except (NoCredentialsError, PartialCredentialsError) as exc:
                logger.error("AWS credentials error: %s", exc)
                return 1
            except ClientError as exc:
                logger.warning(
                    "Check '%s' failed in %s: %s",
                    check_name,
                    region,
                    exc.response["Error"]["Message"],
                )

    logger.info("Scan finished: %d finding(s) found", len(all_findings))

    print(format_findings(all_findings, args.format))

    if args.fail_on_findings and all_findings:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
