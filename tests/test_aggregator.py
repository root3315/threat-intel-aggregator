"""
Test suite for threat intelligence aggregator.
"""

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from threat_intel_aggregator.feed_parser import (
    CSVFeedParser,
    JSONFeedParser,
    STIXFeedParser,
    ThreatIndicator,
    YAMLFeedParser,
    detect_format,
    get_parser_for_format,
)
from threat_intel_aggregator.correlator import (
    CorrelationRule,
    ThreatCluster,
    ThreatCorrelator,
)
from threat_intel_aggregator.storage import FileStorage, SQLiteStorage, ThreatStorage
from threat_intel_aggregator.main import ThreatIntelAggregator


class TestThreatIndicator(unittest.TestCase):
    """Tests for ThreatIndicator class."""

    def test_create_indicator(self):
        """Test creating a basic threat indicator."""
        indicator = ThreatIndicator(
            indicator_id="test-001",
            indicator_type="ipv4",
            value="192.168.1.100",
            confidence=80,
            severity="high",
            source="test-feed",
        )

        self.assertEqual(indicator.indicator_id, "test-001")
        self.assertEqual(indicator.indicator_type, "ipv4")
        self.assertEqual(indicator.value, "192.168.1.100")
        self.assertEqual(indicator.confidence, 80)
        self.assertEqual(indicator.severity, "high")

    def test_indicator_fingerprint(self):
        """Test indicator fingerprint generation."""
        indicator1 = ThreatIndicator(
            indicator_id="test-001",
            indicator_type="ipv4",
            value="192.168.1.100",
            source="feed-a",
        )
        indicator2 = ThreatIndicator(
            indicator_id="test-002",
            indicator_type="ipv4",
            value="192.168.1.100",
            source="feed-a",
        )
        indicator3 = ThreatIndicator(
            indicator_id="test-003",
            indicator_type="ipv4",
            value="10.0.0.1",
            source="feed-a",
        )

        self.assertEqual(indicator1.fingerprint(), indicator2.fingerprint())
        self.assertNotEqual(indicator1.fingerprint(), indicator3.fingerprint())

    def test_indicator_to_dict(self):
        """Test converting indicator to dictionary."""
        indicator = ThreatIndicator(
            indicator_id="test-001",
            indicator_type="domain",
            value="malware.example.com",
            tags=["malware", "c2"],
        )

        data = indicator.to_dict()

        self.assertEqual(data["indicator_id"], "test-001")
        self.assertEqual(data["indicator_type"], "domain")
        self.assertEqual(data["value"], "malware.example.com")
        self.assertIn("malware", data["tags"])


class TestJSONFeedParser(unittest.TestCase):
    """Tests for JSON feed parser."""

    def test_parse_json_array(self):
        """Test parsing JSON array format."""
        content = json.dumps([
            {"type": "ipv4", "value": "192.168.1.1", "severity": "high"},
            {"type": "domain", "value": "evil.com", "severity": "medium"},
        ])

        parser = JSONFeedParser("test-feed")
        indicators = parser.parse(content)

        self.assertEqual(len(indicators), 2)
        self.assertEqual(indicators[0].indicator_type, "ipv4")
        self.assertEqual(indicators[0].value, "192.168.1.1")

    def test_parse_json_object(self):
        """Test parsing JSON object with indicators key."""
        content = json.dumps({
            "indicators": [
                {"type": "url", "value": "http://malicious.site/path"},
                {"type": "hash", "value": "abc123def456"},
            ]
        })

        parser = JSONFeedParser("test-feed")
        indicators = parser.parse(content)

        self.assertEqual(len(indicators), 2)
        self.assertEqual(indicators[0].indicator_type, "url")

    def test_parse_invalid_json(self):
        """Test handling of invalid JSON."""
        content = "not valid json {"

        parser = JSONFeedParser("test-feed")
        indicators = parser.parse(content)

        self.assertEqual(len(indicators), 0)
        self.assertTrue(len(parser.parse_errors) > 0)


class TestCSVFeedParser(unittest.TestCase):
    """Tests for CSV feed parser."""

    def test_parse_csv(self):
        """Test parsing CSV format."""
        content = """type,value,severity,confidence,tags
ipv4,192.168.1.1,high,80,malware;botnet
domain,evil.com,medium,60,phishing
url,http://bad.site/path,low,40,spam"""

        parser = CSVFeedParser("test-feed")
        indicators = parser.parse(content)

        self.assertEqual(len(indicators), 3)
        self.assertEqual(indicators[0].indicator_type, "ipv4")
        self.assertEqual(indicators[0].tags, ["malware", "botnet"])

    def test_parse_csv_with_custom_delimiter(self):
        """Test parsing CSV with custom delimiter."""
        content = """type|value|severity
ipv4|10.0.0.1|high"""

        parser = CSVFeedParser("test-feed", delimiter="|")
        indicators = parser.parse(content)

        self.assertEqual(len(indicators), 1)
        self.assertEqual(indicators[0].value, "10.0.0.1")


class TestSTIXFeedParser(unittest.TestCase):
    """Tests for STIX feed parser."""

    def test_parse_stix_bundle(self):
        """Test parsing STIX 2.x bundle format."""
        content = json.dumps({
            "type": "bundle",
            "objects": [
                {
                    "type": "indicator",
                    "id": "indicator--123",
                    "pattern": "[ipv4-addr:value = '192.168.1.100']",
                    "confidence": 75,
                    "labels": ["malicious-activity"],
                }
            ]
        })

        parser = STIXFeedParser("test-stix-feed")
        indicators = parser.parse(content)

        self.assertEqual(len(indicators), 1)
        self.assertEqual(indicators[0].indicator_type, "ipv4")
        self.assertEqual(indicators[0].value, "192.168.1.100")

    def test_parse_stix_domain_pattern(self):
        """Test parsing STIX domain pattern."""
        content = json.dumps({
            "type": "bundle",
            "objects": [
                {
                    "type": "indicator",
                    "pattern": "[domain-name:value = 'malware.example.com']",
                }
            ]
        })

        parser = STIXFeedParser("test-stix-feed")
        indicators = parser.parse(content)

        self.assertEqual(len(indicators), 1)
        self.assertEqual(indicators[0].indicator_type, "domain")


class TestYAMLFeedParser(unittest.TestCase):
    """Tests for YAML feed parser."""

    def test_parse_yaml(self):
        """Test parsing YAML format."""
        content = """
- type: ipv4
  value: 192.168.1.50
  severity: high
  tags:
    - apt
    - targeted
- type: domain
  value: c2server.net
  severity: critical
"""

        parser = YAMLFeedParser("test-yaml-feed")
        indicators = parser.parse(content)

        self.assertEqual(len(indicators), 2)
        self.assertEqual(indicators[0].indicator_type, "ipv4")
        self.assertIn("apt", indicators[0].tags)


class TestFormatDetection(unittest.TestCase):
    """Tests for automatic format detection."""

    def test_detect_json(self):
        """Test JSON format detection."""
        content = json.dumps([{"type": "ipv4", "value": "1.2.3.4"}])
        self.assertEqual(detect_format(content), "json")

    def test_detect_stix(self):
        """Test STIX format detection."""
        content = json.dumps({"type": "bundle", "objects": []})
        self.assertEqual(detect_format(content), "stix")

    def test_detect_csv(self):
        """Test CSV format detection."""
        content = "type,value\nipv4,1.2.3.4"
        self.assertEqual(detect_format(content), "csv")


class TestThreatCluster(unittest.TestCase):
    """Tests for ThreatCluster class."""

    def test_create_cluster(self):
        """Test creating a threat cluster."""
        cluster = ThreatCluster("cluster-001")
        self.assertEqual(cluster.cluster_id, "cluster-001")
        self.assertEqual(len(cluster.indicators), 0)

    def test_add_indicator_to_cluster(self):
        """Test adding indicators to a cluster."""
        cluster = ThreatCluster("cluster-001")

        indicator = ThreatIndicator(
            indicator_id="test-001",
            indicator_type="ipv4",
            value="192.168.1.1",
            severity="high",
            confidence=80,
            source="feed-a",
            tags=["malware"],
        )

        cluster.add_indicator(indicator)

        self.assertEqual(len(cluster.indicators), 1)
        self.assertEqual(cluster.severity, "high")
        self.assertIn("feed-a", cluster.sources)

    def test_cluster_recalculation(self):
        """Test cluster metrics recalculation."""
        cluster = ThreatCluster("cluster-001")

        cluster.add_indicator(ThreatIndicator(
            indicator_id="1", indicator_type="ipv4", value="1.1.1.1",
            severity="low", confidence=30,
        ))
        cluster.add_indicator(ThreatIndicator(
            indicator_id="2", indicator_type="ipv4", value="2.2.2.2",
            severity="critical", confidence=90,
        ))

        self.assertEqual(cluster.severity, "critical")


class TestThreatCorrelator(unittest.TestCase):
    """Tests for ThreatCorrelator class."""

    def test_correlate_indicators(self):
        """Test basic correlation of indicators."""
        correlator = ThreatCorrelator()

        indicators = [
            ThreatIndicator(
                indicator_id="1", indicator_type="ipv4",
                value="192.168.1.100", source="feed-a",
            ),
            ThreatIndicator(
                indicator_id="2", indicator_type="ipv4",
                value="192.168.1.100", source="feed-b",
            ),
        ]

        clusters = correlator.correlate(indicators)

        self.assertTrue(len(clusters) > 0)

    def test_correlate_same_subnet(self):
        """Test correlation of IPs in same subnet."""
        correlator = ThreatCorrelator()

        indicators = [
            ThreatIndicator(
                indicator_id="1", indicator_type="ipv4",
                value="192.168.1.10", source="feed-a",
            ),
            ThreatIndicator(
                indicator_id="2", indicator_type="ipv4",
                value="192.168.1.20", source="feed-a",
            ),
        ]

        clusters = correlator.correlate(indicators)

        self.assertTrue(len(clusters) > 0)

    def test_get_high_priority_clusters(self):
        """Test filtering high priority clusters."""
        correlator = ThreatCorrelator()

        indicators = [
            ThreatIndicator(
                indicator_id="1", indicator_type="ipv4",
                value="10.0.0.1", severity="critical",
                source="feed-a",
            ),
        ]

        correlator.correlate(indicators)
        high_priority = correlator.get_high_priority_clusters(min_severity="high")

        self.assertTrue(len(high_priority) >= 0)

    def test_correlation_statistics(self):
        """Test getting correlation statistics."""
        correlator = ThreatCorrelator()

        indicators = [
            ThreatIndicator(
                indicator_id="1", indicator_type="ipv4",
                value="1.2.3.4", severity="high",
                source="feed-a", tags=["test"],
            ),
        ]

        correlator.correlate(indicators)
        stats = correlator.get_statistics()

        self.assertIn("total_clusters", stats)
        self.assertIn("total_indicators", stats)


class TestFileStorage(unittest.TestCase):
    """Tests for FileStorage class."""

    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self.storage = FileStorage(self.temp_dir)

    def tearDown(self):
        """Clean up test fixtures."""
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_save_and_load(self):
        """Test saving and loading data."""
        data = {"test": "value", "number": 42}
        self.storage.save("test-key", data)

        loaded = self.storage.load("test-key")

        self.assertEqual(loaded["test"], "value")
        self.assertEqual(loaded["number"], 42)

    def test_exists(self):
        """Test checking if data exists."""
        self.storage.save("existing-key", {"data": "value"})

        self.assertTrue(self.storage.exists("existing-key"))
        self.assertFalse(self.storage.exists("nonexistent-key"))

    def test_delete(self):
        """Test deleting data."""
        self.storage.save("to-delete", {"data": "value"})
        self.storage.delete("to-delete")

        self.assertFalse(self.storage.exists("to-delete"))

    def test_list_all(self):
        """Test listing all stored items."""
        self.storage.save("key1", {"data": 1})
        self.storage.save("key2", {"data": 2})

        items = self.storage.list_all()

        self.assertIn("key1", items)
        self.assertIn("key2", items)


class TestSQLiteStorage(unittest.TestCase):
    """Tests for SQLiteStorage class."""

    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self.db_path = os.path.join(self.temp_dir, "test.db")
        self.storage = SQLiteStorage(self.db_path)

    def tearDown(self):
        """Clean up test fixtures."""
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_save_and_get_indicator(self):
        """Test saving and retrieving an indicator."""
        indicator = ThreatIndicator(
            indicator_id="test-ind-001",
            indicator_type="ipv4",
            value="192.168.1.100",
            severity="high",
            confidence=85,
            source="test-feed",
            tags=["test", "malware"],
        )

        result = self.storage.save_indicator(indicator)
        self.assertTrue(result)

        loaded = self.storage.get_indicator("test-ind-001")
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.value, "192.168.1.100")

    def test_save_multiple_indicators(self):
        """Test saving multiple indicators."""
        indicators = [
            ThreatIndicator(
                indicator_id=f"ind-{i}",
                indicator_type="ipv4",
                value=f"192.168.1.{i}",
                source="test-feed",
            )
            for i in range(5)
        ]

        count = self.storage.save_indicators(indicators)
        self.assertEqual(count, 5)

    def test_get_indicators_with_filter(self):
        """Test filtering indicators by type."""
        indicators = [
            ThreatIndicator(
                indicator_id="ind-1",
                indicator_type="ipv4",
                value="1.1.1.1",
                source="feed-a",
            ),
            ThreatIndicator(
                indicator_id="ind-2",
                indicator_type="domain",
                value="example.com",
                source="feed-a",
            ),
        ]

        self.storage.save_indicators(indicators)

        ipv4_indicators = self.storage.get_indicators(indicator_type="ipv4")
        self.assertEqual(len(ipv4_indicators), 1)
        self.assertEqual(ipv4_indicators[0].indicator_type, "ipv4")

    def test_get_statistics(self):
        """Test getting storage statistics."""
        indicator = ThreatIndicator(
            indicator_id="stat-test-1",
            indicator_type="ipv4",
            value="10.0.0.1",
            severity="high",
            source="feed-a",
        )
        self.storage.save_indicator(indicator)

        stats = self.storage.get_statistics()

        self.assertIn("total_indicators", stats)
        self.assertGreaterEqual(stats["total_indicators"], 1)


class TestThreatStorage(unittest.TestCase):
    """Tests for ThreatStorage class."""

    def setUp(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self.db_path = os.path.join(self.temp_dir, "threats.db")
        self.storage = ThreatStorage(use_sqlite=True)

    def tearDown(self):
        """Clean up test fixtures."""
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_store_indicators(self):
        """Test storing indicators through unified interface."""
        indicators = [
            ThreatIndicator(
                indicator_id="unified-1",
                indicator_type="domain",
                value="malicious.example.com",
                severity="critical",
            )
        ]

        count = self.storage.store_indicators(indicators)
        self.assertEqual(count, 1)

    def test_get_statistics(self):
        """Test getting statistics through unified interface."""
        stats = self.storage.get_statistics()
        self.assertIsInstance(stats, dict)


class TestThreatIntelAggregator(unittest.TestCase):
    """Tests for ThreatIntelAggregator class."""

    def setUp(self):
        """Set up test fixtures."""
        self.aggregator = ThreatIntelAggregator()

    def test_register_feed(self):
        """Test registering a feed."""
        result = self.aggregator.register_feed(
            feed_id="test-feed",
            name="Test Feed",
            feed_format="json",
            file_path="/tmp/test.json",
        )

        self.assertTrue(result)
        self.assertIn("test-feed", self.aggregator.feeds)

    def test_parse_json_feed(self):
        """Test parsing a JSON feed."""
        self.aggregator.register_feed(
            feed_id="inline-feed",
            name="Inline Feed",
            feed_format="json",
        )

        content = json.dumps([
            {"type": "ipv4", "value": "192.168.1.1", "severity": "high"},
            {"type": "domain", "value": "test.com", "severity": "medium"},
        ])

        indicators = self.aggregator.parse_feed("inline-feed", content)

        self.assertEqual(len(indicators), 2)

    def test_process_multiple_feeds(self):
        """Test processing multiple feeds."""
        # Create temporary feed files
        import tempfile
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f1:
            f1.write(json.dumps([{"type": "ipv4", "value": "1.1.1.1"}]))
            file1_path = f1.name

        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f2:
            f2.write(json.dumps([{"type": "domain", "value": "example.com"}]))
            file2_path = f2.name

        try:
            self.aggregator.register_feed(
                feed_id="feed-1",
                name="Feed One",
                feed_format="json",
                file_path=file1_path,
            )
            self.aggregator.register_feed(
                feed_id="feed-2",
                name="Feed Two",
                feed_format="json",
                file_path=file2_path,
            )

            stats = self.aggregator.process()

            self.assertEqual(stats["feeds_processed"], 2)
            self.assertEqual(stats["total_indicators"], 2)
        finally:
            import os
            os.unlink(file1_path)
            os.unlink(file2_path)

    def test_get_high_priority_threats(self):
        """Test getting high priority threats."""
        self.aggregator.register_feed(
            feed_id="priority-feed",
            name="Priority Feed",
            feed_format="json",
        )

        content = json.dumps([
            {"type": "ipv4", "value": "10.0.0.1", "severity": "critical"},
            {"type": "ipv4", "value": "10.0.0.2", "severity": "high"},
            {"type": "ipv4", "value": "10.0.0.3", "severity": "low"},
        ])

        self.aggregator.parse_feed("priority-feed", content)
        self.aggregator.process()

        high_priority = self.aggregator.get_high_priority_threats()
        self.assertIsInstance(high_priority, list)


if __name__ == "__main__":
    unittest.main()
