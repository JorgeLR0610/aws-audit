import json
from dataclasses import asdict

from aws_audit.models import Finding


def format_json(findings: list[Finding]) -> str:
    return json.dumps([asdict(f) for f in findings], indent=2)


def format_table(findings: list[Finding]) -> str:
    if not findings:
        return "No findings found."

    headers = ("SEVERITY", "CHECK", "REGION", "RESOURCE ID", "MESSAGE")
    rows = [
        (str(f.severity), f.check, f.region, f.resource_id, f.message) for f in findings
    ]

    widths = [
        max(len(str(cell)) for cell in col) for col in zip(headers, *rows, strict=True)
    ]

    def render_row(values: tuple[str, ...]) -> str:
        return "  ".join(val.ljust(w) for val, w in zip(values, widths, strict=True))

    separator = "  ".join("-" * w for w in widths)
    lines = [render_row(headers), separator, *(render_row(row) for row in rows)]
    return "\n".join(lines)


def format_findings(findings: list[Finding], output_format: str) -> str:
    if output_format == "json":
        return format_json(findings)
    if output_format == "table":
        return format_table(findings)
    raise ValueError(f"Unsupported format: {output_format}")
