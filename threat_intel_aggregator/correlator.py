"""
Correlator module for threat intelligence aggregator.
Handles correlation of threat indicators across multiple feeds to identify
related threats, campaigns, and attack patterns.
"""

import ipaddress
import re
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple

from .feed_parser import ThreatIndicator


class CorrelationRule:
    """Represents a rule for correlating threat indicators."""

    def __init__(
        self,
        rule_id: str,
        name: str,
        description: str,
        condition: callable,
        severity_boost: int = 10,
        confidence_boost: int = 5,
    ):
        self.rule_id = rule_id
        self.name = name
        self.description = description
        self.condition = condition
        self.severity_boost = severity_boost
        self.confidence_boost = confidence_boost

    def matches(self, indicators: List[ThreatIndicator]) -> List[ThreatIndicator]:
        """Check if the rule matches the given indicators."""
        return self.condition(indicators)


class ThreatCluster:
    """Represents a cluster of correlated threat indicators."""

    def __init__(self, cluster_id: str):
        self.cluster_id = cluster_id
        self.indicators: List[ThreatIndicator] = []
        self.created_at = datetime.utcnow()
        self.updated_at = datetime.utcnow()
        self.cluster_type = "unknown"
        self.tags: Set[str] = set()
        self.sources: Set[str] = set()
        self.severity = "low"
        self.confidence = 0

    def add_indicator(self, indicator: ThreatIndicator) -> None:
        """Add an indicator to the cluster."""
        self.indicators.append(indicator)
        self.updated_at = datetime.utcnow()
        self.tags.update(indicator.tags)
        self.sources.add(indicator.source)
        self._recalculate_metrics()

    def _recalculate_metrics(self) -> None:
        """Recalculate cluster severity and confidence."""
        if not self.indicators:
            return

        severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        max_severity = max(
            self.indicators,
            key=lambda x: severity_order.get(x.severity, 0),
        ).severity
        self.severity = max_severity

        total_confidence = sum(i.confidence for i in self.indicators)
        self.confidence = min(100, total_confidence // len(self.indicators) + 10)

        indicator_types = set(i.indicator_type for i in self.indicators)
        if "campaign" in self.tags or len(self.sources) >= 3:
            self.cluster_type = "campaign"
        elif len(indicator_types) >= 3:
            self.cluster_type = "multi-vector"
        elif any("malware" in t.lower() for t in self.tags):
            self.cluster_type = "malware"
        elif any("apt" in t.lower() for t in self.tags):
            self.cluster_type = "apt"
        else:
            self.cluster_type = "generic"

    def to_dict(self) -> Dict[str, Any]:
        """Convert cluster to dictionary representation."""
        return {
            "cluster_id": self.cluster_id,
            "cluster_type": self.cluster_type,
            "indicator_count": len(self.indicators),
            "severity": self.severity,
            "confidence": self.confidence,
            "sources": list(self.sources),
            "tags": list(self.tags),
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "indicators": [i.to_dict() for i in self.indicators[:10]],
        }

    def __repr__(self) -> str:
        return f"ThreatCluster(id={self.cluster_id}, type={self.cluster_type}, indicators={len(self.indicators)})"


class ThreatCorrelator:
    """Main correlator engine for threat intelligence."""

    def __init__(self):
        self.clusters: Dict[str, ThreatCluster] = {}
        self.correlation_rules: List[CorrelationRule] = []
        self._init_default_rules()
        self._cluster_counter = 0

    def _init_default_rules(self) -> None:
        """Initialize default correlation rules."""
        self.correlation_rules = [
            CorrelationRule(
                rule_id="same_value",
                name="Same Indicator Value",
                description="Indicators with identical values across feeds",
                condition=self._rule_same_value,
                severity_boost=15,
                confidence_boost=20,
            ),
            CorrelationRule(
                rule_id="same_subnet",
                name="Same Subnet",
                description="IP addresses in the same /24 subnet",
                condition=self._rule_same_subnet,
                severity_boost=10,
                confidence_boost=10,
            ),
            CorrelationRule(
                rule_id="same_domain_family",
                name="Same Domain Family",
                description="Domains sharing the same registered domain",
                condition=self._rule_same_domain_family,
                severity_boost=12,
                confidence_boost=15,
            ),
            CorrelationRule(
                rule_id="same_tags",
                name="Common Tags",
                description="Indicators sharing multiple tags",
                condition=self._rule_same_tags,
                severity_boost=8,
                confidence_boost=10,
            ),
            CorrelationRule(
                rule_id="temporal_proximity",
                name="Temporal Proximity",
                description="Indicators reported within same timeframe",
                condition=self._rule_temporal_proximity,
                severity_boost=5,
                confidence_boost=5,
            ),
        ]

    def correlate(self, indicators: List[ThreatIndicator]) -> List[ThreatCluster]:
        """Correlate a list of indicators and return clusters."""
        if not indicators:
            return []

        self._reset_clusters()

        for rule in self.correlation_rules:
            matching_groups = self._apply_rule(rule, indicators)
            for group in matching_groups:
                self._create_or_update_cluster(group, rule)

        orphaned = self._find_orphaned_indicators(indicators)
        for indicator in orphaned:
            self._create_single_cluster(indicator)

        return list(self.clusters.values())

    def _reset_clusters(self) -> None:
        """Reset all clusters for new correlation run."""
        self.clusters = {}
        self._cluster_counter = 0

    def _apply_rule(
        self, rule: CorrelationRule, indicators: List[ThreatIndicator]
    ) -> List[List[ThreatIndicator]]:
        """Apply a correlation rule and return matching groups."""
        return rule.matches(indicators)

    def _rule_same_value(self, indicators: List[ThreatIndicator]) -> List[List[ThreatIndicator]]:
        """Group indicators by identical values."""
        groups: Dict[str, List[ThreatIndicator]] = defaultdict(list)
        for ind in indicators:
            key = f"{ind.indicator_type}:{ind.value}"
            groups[key].append(ind)
        return [g for g in groups.values() if len(g) >= 1]

    def _rule_same_subnet(self, indicators: List[ThreatIndicator]) -> List[List[ThreatIndicator]]:
        """Group IP addresses by /24 subnet."""
        subnets: Dict[str, List[ThreatIndicator]] = defaultdict(list)

        for ind in indicators:
            if ind.indicator_type in ("ipv4", "ip"):
                try:
                    ip = ipaddress.ip_address(ind.value)
                    if isinstance(ip, ipaddress.IPv4Address):
                        network = ipaddress.ip_network(f"{ind.value}/24", strict=False)
                        subnets[str(network)].append(ind)
                except ValueError:
                    continue

        return [g for g in subnets.values() if len(g) >= 2]

    def _rule_same_domain_family(
        self, indicators: List[ThreatIndicator]
    ) -> List[List[ThreatIndicator]]:
        """Group domains by registered domain (last two parts)."""
        domains: Dict[str, List[ThreatIndicator]] = defaultdict(list)

        for ind in indicators:
            if ind.indicator_type in ("domain", "url"):
                domain = self._extract_registered_domain(ind.value)
                if domain:
                    domains[domain].append(ind)

        return [g for g in domains.values() if len(g) >= 2]

    def _extract_registered_domain(self, value: str) -> Optional[str]:
        """Extract registered domain from a domain or URL."""
        if value.startswith(("http://", "https://")):
            value = re.sub(r"^https?://", "", value)
        value = value.split("/")[0]
        value = value.split(":")[0]

        parts = value.split(".")
        if len(parts) >= 2:
            return ".".join(parts[-2:])
        return None

    def _rule_same_tags(self, indicators: List[ThreatIndicator]) -> List[List[ThreatIndicator]]:
        """Group indicators by common tags."""
        tag_groups: Dict[str, List[ThreatIndicator]] = defaultdict(list)

        for ind in indicators:
            for tag in ind.tags:
                tag_groups[tag].append(ind)

        return [g for g in tag_groups.values() if len(g) >= 2]

    def _rule_temporal_proximity(
        self, indicators: List[ThreatIndicator]
    ) -> List[List[ThreatIndicator]]:
        """Group indicators reported within 24 hours of each other."""
        time_windows: Dict[str, List[ThreatIndicator]] = defaultdict(list)

        for ind in indicators:
            if ind.first_seen:
                window_key = ind.first_seen.strftime("%Y-%m-%d")
                time_windows[window_key].append(ind)

        return [g for g in time_windows.values() if len(g) >= 2]

    def _create_or_update_cluster(
        self, indicators: List[ThreatIndicator], rule: CorrelationRule
    ) -> None:
        """Create or update a cluster based on correlated indicators."""
        cluster_key = self._generate_cluster_key(indicators, rule)

        if cluster_key not in self.clusters:
            self._cluster_counter += 1
            cluster = ThreatCluster(f"cluster_{self._cluster_counter:04d}")
            cluster.cluster_type = rule.name
            self.clusters[cluster_key] = cluster
        else:
            cluster = self.clusters[cluster_key]

        for ind in indicators:
            if ind not in cluster.indicators:
                cluster.add_indicator(ind)
                ind.severity = self._boost_severity(ind.severity, rule.severity_boost)
                ind.confidence = min(100, ind.confidence + rule.confidence_boost)

    def _generate_cluster_key(
        self, indicators: List[ThreatIndicator], rule: CorrelationRule
    ) -> str:
        """Generate a unique key for a cluster."""
        ids = sorted(i.fingerprint() for i in indicators)
        return f"{rule.rule_id}:{':'.join(ids[:5])}"

    def _boost_severity(self, severity: str, boost: int) -> str:
        """Boost severity level based on correlation."""
        severity_order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        current_level = severity_order.get(severity, 2)
        new_level = min(4, current_level + (1 if boost >= 10 else 0))

        reverse_order = {1: "low", 2: "medium", 3: "high", 4: "critical"}
        return reverse_order[new_level]

    def _find_orphaned_indicators(
        self, indicators: List[ThreatIndicator]
    ) -> List[ThreatIndicator]:
        """Find indicators not included in any cluster."""
        clustered_ids = set()
        for cluster in self.clusters.values():
            for ind in cluster.indicators:
                clustered_ids.add(ind.fingerprint())

        return [i for i in indicators if i.fingerprint() not in clustered_ids]

    def _create_single_cluster(self, indicator: ThreatIndicator) -> None:
        """Create a cluster with a single indicator."""
        self._cluster_counter += 1
        cluster = ThreatCluster(f"cluster_{self._cluster_counter:04d}")
        cluster.add_indicator(indicator)
        cluster.cluster_type = "single"
        self.clusters[cluster.fingerprint() if hasattr(cluster, 'fingerprint') else str(self._cluster_counter)] = cluster

    def get_high_priority_clusters(self, min_severity: str = "high") -> List[ThreatCluster]:
        """Get clusters with severity at or above threshold."""
        severity_order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        threshold = severity_order.get(min_severity, 3)

        return [
            c for c in self.clusters.values()
            if severity_order.get(c.severity, 0) >= threshold
        ]

    def get_statistics(self) -> Dict[str, Any]:
        """Get correlation statistics."""
        if not self.clusters:
            return {"total_clusters": 0}

        cluster_types = defaultdict(int)
        severity_counts = defaultdict(int)
        total_indicators = 0

        for cluster in self.clusters.values():
            cluster_types[cluster.cluster_type] += 1
            severity_counts[cluster.severity] += 1
            total_indicators += len(cluster.indicators)

        return {
            "total_clusters": len(self.clusters),
            "total_indicators": total_indicators,
            "cluster_types": dict(cluster_types),
            "severity_distribution": dict(severity_counts),
            "high_priority_count": len(self.get_high_priority_clusters()),
        }

    def export_clusters(self, format: str = "json") -> Any:
        """Export clusters in specified format."""
        if format == "json":
            return [c.to_dict() for c in self.clusters.values()]
        elif format == "summary":
            return {
                "total": len(self.clusters),
                "high_priority": len(self.get_high_priority_clusters()),
                "stats": self.get_statistics(),
            }
        return list(self.clusters.values())
