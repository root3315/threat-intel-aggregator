"""
Feed parser module for threat intelligence aggregator.
Handles parsing of multiple threat intelligence feed formats including
STIX, OpenIOC, CSV, and JSON feeds.
"""

import csv
import hashlib
import json
import re
from datetime import datetime
from io import StringIO
from typing import Any, Dict, List, Optional

import yaml


class ThreatIndicator:
    """Represents a single threat indicator from a feed."""

    def __init__(
        self,
        indicator_id: str,
        indicator_type: str,
        value: str,
        confidence: int = 50,
        severity: str = "medium",
        source: str = "unknown",
        first_seen: Optional[datetime] = None,
        last_seen: Optional[datetime] = None,
        tags: Optional[List[str]] = None,
        description: str = "",
        raw_data: Optional[Dict[str, Any]] = None,
    ):
        self.indicator_id = indicator_id
        self.indicator_type = indicator_type
        self.value = value
        self.confidence = confidence
        self.severity = severity
        self.source = source
        self.first_seen = first_seen or datetime.utcnow()
        self.last_seen = last_seen or datetime.utcnow()
        self.tags = tags or []
        self.description = description
        self.raw_data = raw_data or {}

    def to_dict(self) -> Dict[str, Any]:
        """Convert indicator to dictionary representation."""
        return {
            "indicator_id": self.indicator_id,
            "indicator_type": self.indicator_type,
            "value": self.value,
            "confidence": self.confidence,
            "severity": self.severity,
            "source": self.source,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "tags": self.tags,
            "description": self.description,
        }

    def fingerprint(self) -> str:
        """Generate a unique fingerprint for this indicator."""
        data = f"{self.indicator_type}:{self.value}:{self.source}"
        return hashlib.sha256(data.encode()).hexdigest()[:16]

    def __repr__(self) -> str:
        return f"ThreatIndicator({self.indicator_type}={self.value}, severity={self.severity})"


class FeedParser:
    """Base class for threat intelligence feed parsers."""

    def __init__(self, feed_name: str = "unknown"):
        self.feed_name = feed_name
        self.parse_errors: List[str] = []

    def parse(self, content: str) -> List[ThreatIndicator]:
        """Parse feed content and return list of indicators."""
        raise NotImplementedError("Subclasses must implement parse()")

    def _generate_id(self, value: str, indicator_type: str) -> str:
        """Generate a unique ID for an indicator."""
        data = f"{self.feed_name}:{indicator_type}:{value}"
        return hashlib.md5(data.encode()).hexdigest()[:12]

    def _parse_datetime(self, dt_string: Optional[str]) -> Optional[datetime]:
        """Parse datetime string in various formats."""
        if not dt_string:
            return None

        formats = [
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S.%fZ",
            "%Y-%m-%dT%H:%M:%S%z",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d",
            "%d/%m/%Y %H:%M:%S",
            "%d/%m/%Y",
        ]

        for fmt in formats:
            try:
                return datetime.strptime(dt_string, fmt)
            except ValueError:
                continue
        return None

    def _normalize_severity(self, severity: Any) -> str:
        """Normalize severity value to standard levels."""
        if severity is None:
            return "medium"

        severity_str = str(severity).lower()
        severity_map = {
            "critical": "critical",
            "high": "high",
            "medium": "medium",
            "low": "low",
            "info": "low",
            "informational": "low",
        }

        try:
            severity_int = int(severity)
            if severity_int >= 90:
                return "critical"
            elif severity_int >= 70:
                return "high"
            elif severity_int >= 40:
                return "medium"
            else:
                return "low"
        except (ValueError, TypeError):
            pass

        return severity_map.get(severity_str, "medium")

    def _normalize_confidence(self, confidence: Any) -> int:
        """Normalize confidence value to 0-100 range."""
        if confidence is None:
            return 50

        try:
            conf_int = int(confidence)
            return max(0, min(100, conf_int))
        except (ValueError, TypeError):
            return 50


class JSONFeedParser(FeedParser):
    """Parser for JSON-formatted threat intelligence feeds."""

    def parse(self, content: str) -> List[ThreatIndicator]:
        """Parse JSON feed content."""
        indicators = []

        try:
            data = json.loads(content)
        except json.JSONDecodeError as e:
            self.parse_errors.append(f"JSON parse error: {e}")
            return indicators

        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            items = data.get("indicators", data.get("threats", data.get("data", [data])))
        else:
            self.parse_errors.append("Invalid JSON structure")
            return indicators

        for item in items:
            if not isinstance(item, dict):
                continue

            indicator = self._parse_json_item(item)
            if indicator:
                indicators.append(indicator)

        return indicators

    def _parse_json_item(self, item: Dict[str, Any]) -> Optional[ThreatIndicator]:
        """Parse a single JSON item into a ThreatIndicator."""
        indicator_type = item.get("type", item.get("indicator_type", "unknown"))
        value = item.get("value", item.get("indicator", item.get("ioc", "")))

        if not value:
            return None

        return ThreatIndicator(
            indicator_id=self._generate_id(value, indicator_type),
            indicator_type=indicator_type,
            value=str(value),
            confidence=self._normalize_confidence(item.get("confidence")),
            severity=self._normalize_severity(item.get("severity")),
            source=self.feed_name,
            first_seen=self._parse_datetime(item.get("first_seen", item.get("created"))),
            last_seen=self._parse_datetime(item.get("last_seen", item.get("modified"))),
            tags=item.get("tags", item.get("labels", [])),
            description=item.get("description", item.get("description_text", "")),
            raw_data=item,
        )


class CSVFeedParser(FeedParser):
    """Parser for CSV-formatted threat intelligence feeds."""

    def __init__(self, feed_name: str = "unknown", delimiter: str = ","):
        super().__init__(feed_name)
        self.delimiter = delimiter

    def parse(self, content: str) -> List[ThreatIndicator]:
        """Parse CSV feed content."""
        indicators = []

        try:
            reader = csv.DictReader(StringIO(content), delimiter=self.delimiter)
            for row in reader:
                indicator = self._parse_csv_row(row)
                if indicator:
                    indicators.append(indicator)
        except csv.Error as e:
            self.parse_errors.append(f"CSV parse error: {e}")

        return indicators

    def _parse_csv_row(self, row: Dict[str, str]) -> Optional[ThreatIndicator]:
        """Parse a single CSV row into a ThreatIndicator."""
        value = row.get("value", row.get("indicator", row.get("ioc", "")))
        if not value:
            return None

        indicator_type = row.get("type", row.get("indicator_type", "unknown"))
        severity = row.get("severity", row.get("risk_level", "medium"))
        confidence = row.get("confidence", row.get("confidence_score", "50"))
        tags_str = row.get("tags", row.get("labels", ""))
        tags = [t.strip() for t in tags_str.split(";") if t.strip()] if tags_str else []

        return ThreatIndicator(
            indicator_id=self._generate_id(value, indicator_type),
            indicator_type=indicator_type,
            value=value.strip(),
            confidence=self._normalize_confidence(confidence),
            severity=self._normalize_severity(severity),
            source=self.feed_name,
            first_seen=self._parse_datetime(row.get("first_seen", row.get("date_added"))),
            last_seen=self._parse_datetime(row.get("last_seen", row.get("date_modified"))),
            tags=tags,
            description=row.get("description", row.get("notes", "")),
            raw_data=dict(row),
        )


class STIXFeedParser(FeedParser):
    """Parser for STIX 2.x formatted threat intelligence feeds."""

    def parse(self, content: str) -> List[ThreatIndicator]:
        """Parse STIX feed content."""
        indicators = []

        try:
            data = json.loads(content)
        except json.JSONDecodeError as e:
            self.parse_errors.append(f"STIX JSON parse error: {e}")
            return indicators

        objects = data.get("objects", [])

        for obj in objects:
            if obj.get("type") == "indicator":
                indicator = self._parse_stix_indicator(obj)
                if indicator:
                    indicators.append(indicator)

        return indicators

    def _parse_stix_indicator(self, obj: Dict[str, Any]) -> Optional[ThreatIndicator]:
        """Parse a STIX indicator object."""
        pattern = obj.get("pattern", "")
        if not pattern:
            return None

        indicator_type, value = self._extract_indicator_from_pattern(pattern)
        if not value:
            return None

        confidence = obj.get("confidence", 50)
        if isinstance(confidence, dict):
            confidence = confidence.get("score", 50)

        return ThreatIndicator(
            indicator_id=obj.get("id", self._generate_id(value, indicator_type)),
            indicator_type=indicator_type,
            value=value,
            confidence=self._normalize_confidence(confidence),
            severity=self._normalize_severity(obj.get("labels", ["medium"])[0] if obj.get("labels") else "medium"),
            source=self.feed_name,
            first_seen=self._parse_datetime(obj.get("created")),
            last_seen=self._parse_datetime(obj.get("modified")),
            tags=obj.get("labels", []),
            description=obj.get("description", ""),
            raw_data=obj,
        )

    def _extract_indicator_from_pattern(self, pattern: str) -> tuple:
        """Extract indicator type and value from STIX pattern."""
        patterns = [
            (r"\[ipv4-addr:value = '([^']+)'\]", "ipv4"),
            (r"\[ipv6-addr:value = '([^']+)'\]", "ipv6"),
            (r"\[domain-name:value = '([^']+)'\]", "domain"),
            (r"\[url:value = '([^']+)'\]", "url"),
            (r"\[file:hashes\.(md5|sha1|sha256) = '([^']+)'\]", "hash"),
            (r"\[email-addr:value = '([^']+)'\]", "email"),
        ]

        for regex, ind_type in patterns:
            match = re.search(regex, pattern, re.IGNORECASE)
            if match:
                if ind_type == "hash":
                    hash_type = match.group(1).lower()
                    return (f"hash-{hash_type}", match.group(2))
                return (ind_type, match.group(1))

        return ("stix-pattern", pattern)


class YAMLFeedParser(FeedParser):
    """Parser for YAML-formatted threat intelligence feeds."""

    def parse(self, content: str) -> List[ThreatIndicator]:
        """Parse YAML feed content."""
        indicators = []

        try:
            data = yaml.safe_load(content)
        except yaml.YAMLError as e:
            self.parse_errors.append(f"YAML parse error: {e}")
            return indicators

        if not isinstance(data, (list, dict)):
            self.parse_errors.append("Invalid YAML structure")
            return indicators

        if isinstance(data, dict):
            items = data.get("indicators", data.get("threats", [data]))
        else:
            items = data

        for item in items:
            if not isinstance(item, dict):
                continue

            indicator = self._parse_yaml_item(item)
            if indicator:
                indicators.append(indicator)

        return indicators

    def _parse_yaml_item(self, item: Dict[str, Any]) -> Optional[ThreatIndicator]:
        """Parse a single YAML item into a ThreatIndicator."""
        indicator_type = item.get("type", item.get("indicator_type", "unknown"))
        value = item.get("value", item.get("indicator", item.get("ioc", "")))

        if not value:
            return None

        return ThreatIndicator(
            indicator_id=self._generate_id(value, indicator_type),
            indicator_type=indicator_type,
            value=str(value),
            confidence=self._normalize_confidence(item.get("confidence")),
            severity=self._normalize_severity(item.get("severity")),
            source=self.feed_name,
            first_seen=self._parse_datetime(item.get("first_seen", item.get("created"))),
            last_seen=self._parse_datetime(item.get("last_seen", item.get("modified"))),
            tags=item.get("tags", item.get("labels", [])),
            description=item.get("description", ""),
            raw_data=item,
        )


def get_parser_for_format(feed_format: str, feed_name: str = "unknown") -> FeedParser:
    """Factory function to get appropriate parser for feed format."""
    parsers = {
        "json": JSONFeedParser,
        "csv": CSVFeedParser,
        "stix": STIXFeedParser,
        "yaml": YAMLFeedParser,
        "yml": YAMLFeedParser,
    }

    parser_class = parsers.get(feed_format.lower(), JSONFeedParser)
    return parser_class(feed_name)


def detect_format(content: str) -> str:
    """Attempt to detect the format of feed content."""
    content_stripped = content.strip()

    if content_stripped.startswith("{") or content_stripped.startswith("["):
        try:
            data = json.loads(content_stripped)
            if isinstance(data, dict) and "objects" in data:
                return "stix"
            return "json"
        except json.JSONDecodeError:
            pass

    if content_stripped.startswith("-") or ":" in content_stripped:
        try:
            yaml.safe_load(content_stripped)
            return "yaml"
        except yaml.YAMLError:
            pass

    if "," in content_stripped and "\n" in content_stripped:
        first_line = content_stripped.split("\n")[0]
        if "," in first_line:
            return "csv"

    return "json"
