# aws-audit

A read-only Python CLI tool to audit AWS accounts for unused EC2 infrastructure and publicly exposed security groups across one or multiple regions.

## Features

`aws-audit` scans your AWS account using read-only EC2 APIs and reports actionable findings in either human-readable table format or machine-readable JSON.

### Available Checks

| Check | Target | Detection Rule | Severity |
| --- | --- | --- | --- |
| `ebs` | Unattached EBS volumes | Volumes with `status=available` | `LOW` |
| `eip` | Unused Elastic IPs | Elastic IPs without an `AssociationId` | `LOW` |
| `snapshots` | Old EBS snapshots | Self-owned (`OwnerIds=["self"]`) snapshots older than or equal to `--snapshot-age` days (default: `30`) | `LOW` |
| `sg` | Open Security Groups | Inbound rules exposing sensitive ports (`22`, `3389`, `5432`, `3306`) or all traffic (`IpProtocol="-1"`) to `0.0.0.0/0` or `::/0` | `HIGH` |

## Requirements

- Python `>= 3.12`
- [`uv`](https://docs.astral.sh/uv/) (recommended) or `pip`
- AWS credentials configured via environment variables, shared config/credentials files (`~/.aws/`), IAM role, or a named AWS profile

### Required IAM Permissions

`aws-audit` only performs read-only `Describe*` calls. A least-privilege IAM policy for running all checks across all regions looks like this:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AwsAuditReadOnly",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeRegions",
        "ec2:DescribeVolumes",
        "ec2:DescribeAddresses",
        "ec2:DescribeSnapshots",
        "ec2:DescribeSecurityGroups"
      ],
      "Resource": "*"
    }
  ]
}
```

## Installation

### Using `uv` (recommended)

```bash
git clone https://github.com/JorgeLR0610/aws-audit.git
cd aws-audit
uv sync
```

Run the CLI within the project environment:

```bash
uv run aws-audit --help
```

Or install it globally as a `uv` tool:

```bash
uv tool install .
```

### Using `pip`

```bash
pip install .
```

## Usage

```bash
aws-audit [OPTIONS]
```

### CLI Options

| Option | Default | Description |
| --- | --- | --- |
| `--profile PROFILE` | `None` | AWS profile name to use (falls back to the default AWS credential chain) |
| `--regions REGIONS` | Profile/env region | Single region, comma-separated list of regions (e.g. `us-east-1,us-west-2`), or `all` to scan every enabled region in the account |
| `--checks CHECKS` | `all` | `all` or a comma-separated subset of `ebs,eip,sg,snapshots` |
| `--snapshot-age DAYS` | `30` | Minimum age in days (must be `> 0`) to flag self-owned snapshots as old |
| `--format {table,json}` | `table` | Output format printed to `stdout` |
| `--fail-on-findings` | `False` | Exit with code `2` when one or more findings are detected |
| `-v`, `--verbose` | `False` | Enable `DEBUG` logging for `aws_audit` |

### Examples

Audit the default region from your AWS profile/environment with all checks:

```bash
aws-audit
```

Audit all enabled regions using a specific AWS profile:

```bash
aws-audit --profile prod --regions all
```

Run only EBS and Security Group checks in two regions and output JSON:

```bash
aws-audit --regions us-east-1,eu-west-1 --checks ebs,sg --format json
```

Flag snapshots older than 90 days with verbose logging:

```bash
aws-audit --checks snapshots --snapshot-age 90 --verbose
```

Use in CI/CD pipelines to fail a job when findings exist:

```bash
aws-audit --regions us-east-1 --fail-on-findings
```

## Output Formats

### Table (`--format table`)

```text
SEVERITY  CHECK      REGION     RESOURCE ID            MESSAGE
--------  ---------  ---------  ---------------------  ---------------------------------------
LOW       ebs        us-east-1  vol-0123456789abcdef0  Unattached volume (100 GiB, gp3)
LOW       eip        us-east-1  eipalloc-0123456789ab  Unattached elastic IP (203.0.113.10)
LOW       snapshots  us-east-1  snap-0123456789abcdef  Old snapshot (50 GiB)
HIGH      sg         us-east-1  sg-0123456789abcdef0   tcp port(s) 22 open to 0.0.0.0/0
```

When no issues are detected, table mode prints:

```text
No findings found.
```

### JSON (`--format json`)

```json
[
  {
    "check": "sg",
    "severity": "HIGH",
    "region": "us-east-1",
    "resource_id": "sg-0123456789abcdef0",
    "message": "tcp port(s) 22 open to 0.0.0.0/0"
  }
]
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Audit completed with no findings (or findings were reported without `--fail-on-findings`) |
| `1` | Configuration error, invalid arguments, missing/invalid AWS credentials, or startup AWS API error |
| `2` | Findings were detected and `--fail-on-findings` was set |

## Error Handling & Network Configuration

- Boto3 clients are configured with `connect_timeout=5s`, `read_timeout=15s`, and standard retries (`max_attempts=3`).
- If an individual check fails in a region due to an AWS `ClientError` (for example, missing permissions or an inaccessible region), `aws-audit` logs a warning and continues running the remaining checks and regions.
- Missing or partial AWS credentials abort execution immediately with exit code `1`.

## Testing

Unit tests use `pytest`, [`moto`](https://docs.getmoto.org/) (`@mock_aws`), and `freezegun` to mock AWS EC2 APIs and snapshot timestamps completely offline without requiring real AWS credentials.

Install dependencies (including the `dev` dependency group) and run the test suite:

```bash
uv sync
uv run pytest -v
```

The test suite in `tests/test_ec2_checks.py` covers:

- **EBS (`check_unattached_ebs`)**: attached vs. unattached volumes and empty accounts.
- **Elastic IPs (`check_unused_eips`)**: associated vs. unassociated EIPs and empty accounts.
- **Snapshots (`check_old_snapshots`)**: old vs. recent snapshots, exact `max_age_days` boundary (`<=`), and custom thresholds.
- **Security Groups (`check_open_sgs`)**: restricted/non-sensitive rules vs. public sensitive ports, port ranges (`0-100` and `3000-6000`), all-traffic rules (`IpProtocol="-1"`), IPv4/IPv6 dual-stack (`0.0.0.0/0` and `::/0`), and public ICMP rules.

## Project Structure

```text
aws-audit/
├── pyproject.toml                 # Project metadata, dependencies, CLI entry point, and pytest config
├── uv.lock                        # Locked dependency versions
├── README.md                      # Project documentation
├── src/
│   └── aws_audit/
│       ├── __init__.py
│       ├── cli.py                 # Argument parsing, region/check resolution, and scan runner
│       ├── models.py              # Severity enum and Finding dataclass
│       ├── formatters.py          # Table and JSON output formatters
│       └── checks/
│           ├── __init__.py
│           └── ec2.py             # EC2 checks (EBS, EIP, snapshots, security groups)
└── tests/
    └── test_ec2_checks.py         # Moto-based unit tests for EC2 checks
```
