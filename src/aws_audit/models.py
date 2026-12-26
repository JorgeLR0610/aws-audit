from dataclasses import dataclass
from enum import StrEnum


class Severity(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


@dataclass
class Finding:
    check: str
    severity: Severity
    region: str
    resource_id: str
    message: str
