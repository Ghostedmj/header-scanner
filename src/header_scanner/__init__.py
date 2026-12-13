"""Header Scanner: grade a website's HTTP security headers."""
from .core import Finding, ScanResult, analyze, fetch, grade_of, parse_raw, scan_headers

__all__ = ["Finding", "ScanResult", "analyze", "fetch", "grade_of", "parse_raw", "scan_headers"]
__version__ = "1.0.0"
