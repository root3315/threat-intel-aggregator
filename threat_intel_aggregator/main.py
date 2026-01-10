#!/usr/bin/env python3
"""
Threat Intelligence Aggregator - Main Entry Point

Aggregates and correlates threat intelligence feeds for unified security analysis.
Supports multiple feed formats including JSON, CSV, STIX, and YAML.
"""

import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from .feed_parser import (
    CSVFeedParser,
    FeedParser,
    JSONFeedParser,
    STIXFeedParser,
    ThreatIndicator,
    YAMLFeedParser,
    detect_format,
    get_parser_for_format,
)
from .correlator import ThreatCluster, ThreatCorrelator
from .storage import SQLiteStorage, ThreatStorage


class ThreatIntelAggregator:
    """Main aggregator class for threat intelligence processing."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.storage = ThreatStorage(use_sqlite=True)
        self.correlator = ThreatCorrelator()
        self.feeds: Dict[str, Dict[str, Any]] = {}
        self.indicators: List[ThreatIndicator] = []
        self.clusters: List[ThreatCluster] = []
        self.processing_stats: Dict[str, Any] = {}

    def register_feed(
        self,
        feed_id: str,
        name: str,
        feed_format: str = "json",
        url: Optional[str] = None,
        file_path: Optional[str] = None,
        enabled: bool = True,
    ) -> bool:
        """Register a threat intelligence feed."""
        self.feeds[feed_id] = {
            "id": feed_id,
            "name": name,
            "format": feed_format,
            "url": url,
            "file_path": file_path,
            "enabled": enabled,
            "last_fetch": None,
            "indicator_count": 0,
        }

        self._save_feed_metadata(feed_id)
        return True

    def _save_feed_metadata(self, feed_id: str) -> None:
        """Save feed metadata to storage."""
        if feed_id in self.feeds:
            feed = self.feeds[feed_id]
            if isinstance(self.storage.backend, SQLiteStorage):
                self.storage.backend.save_feed(feed_id, feed)

    def load_feed_content(self, feed_id: str) -> Optional[str]:
        """Load content from a registered feed."""
        if feed_id not in self.feeds:
            print(f"Feed '{feed_id}' not registered")
            return None

        feed = self.feeds[feed_id]

        if feed.get("file_path"):
            return self._load_from_file(feed["file_path"])
        elif feed.get("url"):
            return self._load_from_url(feed["url"])

        return None

    def _load_from_file(self, file_path: str) -> Optional[str]:
        """Load feed content from a local file."""
        try:
            path = Path(file_path)
            if path.exists():
                with open(path, "r", encoding="utf-8") as f:
                    return f.read()
        except (IOError, OSError) as e:
            print(f"Error loading file {file_path}: {e}")
        return None

    def _load_from_url(self, url: str) -> Optional[str]:
        """Load feed content from a URL."""
        try:
            import requests

            response = requests.get(url, timeout=30)
            response.raise_for_status()
            return response.text
        except ImportError:
            print("requests library not available for URL fetching")
            return None
        except Exception as e:
            print(f"Error fetching URL {url}: {e}")
            return None

    def parse_feed(self, feed_id: str, content: Optional[str] = None) -> List[ThreatIndicator]:
        """Parse a feed and extract threat indicators."""
        if feed_id not in self.feeds:
            print(f"Feed '{feed_id}' not registered")
            return []

        feed = self.feeds[feed_id]

        if content is None:
            content = self.load_feed_content(feed_id)
            if content is None:
                return []

        feed_format = feed.get("format", "json")
        if feed_format == "auto":
            feed_format = detect_format(content)

        parser = get_parser_for_format(feed_format, feed.get("name", feed_id))
        indicators = parser.parse(content)

        if parser.parse_errors:
            for error in parser.parse_errors:
                print(f"Parse warning for {feed_id}: {error}")

        self.feeds[feed_id]["indicator_count"] = len(indicators)
        self.feeds[feed_id]["last_fetch"] = datetime.utcnow().isoformat()
        self._save_feed_metadata(feed_id)

        return indicators

    def add_indicators(self, indicators: List[ThreatIndicator]) -> int:
        """Add indicators to the aggregator."""
        self.indicators.extend(indicators)
        return len(indicators)

    def process(self, feed_ids: Optional[List[str]] = None) -> Dict[str, Any]:
        """Process registered feeds and correlate indicators."""
        start_time = datetime.utcnow()

        if feed_ids is None:
            feed_ids = [f_id for f_id, f in self.feeds.items() if f.get("enabled", True)]

        total_indicators = 0
        for feed_id in feed_ids:
            indicators = self.parse_feed(feed_id)
            count = self.add_indicators(indicators)
            total_indicators += count
            print(f"Processed feed '{feed_id}': {count} indicators")

        print(f"\nCorrelating {len(self.indicators)} indicators...")
        self.clusters = self.correlator.correlate(self.indicators)

        end_time = datetime.utcnow()
        processing_time = (end_time - start_time).total_seconds()

        self.processing_stats = {
            "feeds_processed": len(feed_ids),
            "total_indicators": total_indicators,
            "total_clusters": len(self.clusters),
            "high_priority_clusters": len(self.correlator.get_high_priority_clusters()),
            "processing_time_seconds": processing_time,
            "timestamp": end_time.isoformat(),
        }

        return self.processing_stats

    def store_results(self) -> bool:
        """Store processed indicators and clusters."""
        stored = self.storage.store_indicators(self.indicators)
        print(f"Stored {stored} indicators")

        for cluster in self.clusters:
            if isinstance(self.storage.backend, SQLiteStorage):
                self.storage.backend.save_cluster(cluster.cluster_id, cluster.to_dict())

        return True

    def get_high_priority_threats(self) -> List[ThreatCluster]:
        """Get high priority threat clusters."""
        return self.correlator.get_high_priority_clusters(min_severity="high")

    def export_results(self, output_path: str, format: str = "json") -> bool:
        """Export processing results to a file."""
        try:
            data = {
                "export_timestamp": datetime.utcnow().isoformat(),
                "statistics": self.processing_stats,
                "clusters": [c.to_dict() for c in self.clusters],
                "high_priority": [c.to_dict() for c in self.get_high_priority_threats()],
            }

            with open(output_path, "w", encoding="utf-8") as f:
                if format == "json":
                    json.dump(data, f, indent=2, default=str)
                else:
                    f.write(str(data))

            print(f"Results exported to {output_path}")
            return True
        except (IOError, OSError) as e:
            print(f"Error exporting results: {e}")
            return False

    def print_summary(self) -> None:
        """Print a summary of processing results."""
        print("\n" + "=" * 60)
        print("THREAT INTELLIGENCE AGGREGATION SUMMARY")
        print("=" * 60)

        stats = self.processing_stats
        print(f"\nProcessing Statistics:")
        print(f"  Feeds Processed:     {stats.get('feeds_processed', 0)}")
        print(f"  Total Indicators:    {stats.get('total_indicators', 0)}")
        print(f"  Threat Clusters:     {stats.get('total_clusters', 0)}")
        print(f"  High Priority:       {stats.get('high_priority_clusters', 0)}")
        print(f"  Processing Time:     {stats.get('processing_time_seconds', 0):.2f}s")

        corr_stats = self.correlator.get_statistics()
        if corr_stats.get("cluster_types"):
            print(f"\nCluster Types:")
            for ctype, count in corr_stats["cluster_types"].items():
                print(f"  {ctype}: {count}")

        if corr_stats.get("severity_distribution"):
            print(f"\nSeverity Distribution:")
            for severity, count in corr_stats["severity_distribution"].items():
                print(f"  {severity}: {count}")

        high_priority = self.get_high_priority_threats()
        if high_priority:
            print(f"\nHigh Priority Threats:")
            for cluster in high_priority[:5]:
                print(f"  - {cluster.cluster_id}: {cluster.cluster_type} "
                      f"(severity={cluster.severity}, indicators={len(cluster.indicators)})")

        print("\n" + "=" * 60)


def load_config(config_path: str) -> Dict[str, Any]:
    """Load configuration from a JSON or YAML file."""
    path = Path(config_path)
    if not path.exists():
        return {}

    with open(path, "r", encoding="utf-8") as f:
        content = f.read()

    if path.suffix in (".yaml", ".yml"):
        import yaml
        return yaml.safe_load(content) or {}
    else:
        return json.loads(content)


def main():
    """Main entry point for the threat intelligence aggregator."""
    parser = argparse.ArgumentParser(
        description="Threat Intelligence Aggregator - Aggregate and correlate threat feeds"
    )
    parser.add_argument(
        "-c", "--config",
        help="Path to configuration file (JSON or YAML)"
    )
    parser.add_argument(
        "-f", "--feed",
        action="append",
        help="Feed file to process (format: id:name:format:path)"
    )
    parser.add_argument(
        "-o", "--output",
        help="Output file for results"
    )
    parser.add_argument(
        "--format",
        choices=["json", "csv", "stix", "yaml", "auto"],
        default="auto",
        help="Feed format (default: auto-detect)"
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Print summary only"
    )
    parser.add_argument(
        "--store",
        action="store_true",
        help="Store results in database"
    )
    parser.add_argument(
        "--stats",
        action="store_true",
        help="Show storage statistics"
    )

    args = parser.parse_args()

    config = load_config(args.config) if args.config else {}
    aggregator = ThreatIntelAggregator(config)

    if args.stats:
        stats = aggregator.storage.get_statistics()
        print("Storage Statistics:")
        for key, value in stats.items():
            print(f"  {key}: {value}")
        return 0

    if args.feed:
        for feed_spec in args.feed:
            parts = feed_spec.split(":")
            if len(parts) >= 4:
                feed_id, name, feed_format, file_path = parts[0], parts[1], parts[2], parts[3]
            elif len(parts) == 3:
                feed_id, name, file_path = parts
                feed_format = "auto"
            else:
                print(f"Invalid feed specification: {feed_spec}")
                continue

            aggregator.register_feed(
                feed_id=feed_id,
                name=name,
                feed_format=feed_format,
                file_path=file_path,
            )

    if not aggregator.feeds:
        print("No feeds registered. Use -f to add feeds or -c for config file.")
        print("\nExample usage:")
        print("  threat-intel-aggregator -f myfeed:MyFeed:json:threats.json")
        print("  threat-intel-aggregator -c config.yaml -o results.json --store")
        return 1

    aggregator.process()

    if args.summary:
        aggregator.print_summary()
        return 0

    if args.store:
        aggregator.store_results()

    if args.output:
        aggregator.export_results(args.output)

    aggregator.print_summary()

    return 0


if __name__ == "__main__":
    sys.exit(main())
