"""
Threat Intelligence Aggregator

A Python package for aggregating and correlating threat intelligence feeds
for unified security analysis.
"""

__version__ = "1.0.0"
__author__ = "Security Team"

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
from .correlator import CorrelationRule, ThreatCluster, ThreatCorrelator
from .storage import FileStorage, SQLiteStorage, ThreatStorage
from .main import ThreatIntelAggregator, main

__all__ = [
    "ThreatIntelAggregator",
    "ThreatIndicator",
    "ThreatCorrelator",
    "ThreatCluster",
    "FeedParser",
    "JSONFeedParser",
    "CSVFeedParser",
    "STIXFeedParser",
    "YAMLFeedParser",
    "CorrelationRule",
    "FileStorage",
    "SQLiteStorage",
    "ThreatStorage",
    "detect_format",
    "get_parser_for_format",
    "main",
]
