"""Phishing email analyzer: header, SPF/DKIM/DMARC and link checks for .eml files."""

from .analyzer import Report, Finding, analyze_bytes, analyze_file

__all__ = ["Report", "Finding", "analyze_bytes", "analyze_file"]
__version__ = "1.0.0"
