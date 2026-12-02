"""ha-customs: risk scoring for Home Assistant custom integrations."""

from .models import Finding, Report, Severity
from .scanner import scan

__all__ = ["Finding", "Report", "Severity", "scan"]
__version__ = "0.1.0"
