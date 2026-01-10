"""
Storage module for threat intelligence aggregator.
Handles persistence and retrieval of threat indicators and clusters.
"""

import json
import os
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

from .feed_parser import ThreatIndicator


class StorageBackend:
    """Base class for storage backends."""

    def save(self, data: Any) -> bool:
        """Save data to storage."""
        raise NotImplementedError("Subclasses must implement save()")

    def load(self) -> Any:
        """Load data from storage."""
        raise NotImplementedError("Subclasses must implement load()")

    def delete(self, identifier: str) -> bool:
        """Delete data from storage."""
        raise NotImplementedError("Subclasses must implement delete()")

    def exists(self, identifier: str) -> bool:
        """Check if data exists in storage."""
        raise NotImplementedError("Subclasses must implement exists()")


class FileStorage(StorageBackend):
    """File-based storage backend using JSON files."""

    def __init__(self, base_path: str = "./data"):
        self.base_path = Path(base_path)
        self.base_path.mkdir(parents=True, exist_ok=True)

    def _get_file_path(self, identifier: str) -> Path:
        """Get file path for an identifier."""
        safe_id = identifier.replace("/", "_").replace("\\", "_")
        return self.base_path / f"{safe_id}.json"

    def save(self, identifier: str, data: Any) -> bool:
        """Save data to a JSON file."""
        try:
            file_path = self._get_file_path(identifier)
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, default=str)
            return True
        except (IOError, OSError, TypeError) as e:
            print(f"FileStorage save error: {e}")
            return False

    def load(self, identifier: str) -> Optional[Any]:
        """Load data from a JSON file."""
        try:
            file_path = self._get_file_path(identifier)
            if not file_path.exists():
                return None
            with open(file_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except (IOError, OSError, json.JSONDecodeError) as e:
            print(f"FileStorage load error: {e}")
            return None

    def delete(self, identifier: str) -> bool:
        """Delete a JSON file."""
        try:
            file_path = self._get_file_path(identifier)
            if file_path.exists():
                file_path.unlink()
            return True
        except OSError as e:
            print(f"FileStorage delete error: {e}")
            return False

    def exists(self, identifier: str) -> bool:
        """Check if a JSON file exists."""
        return self._get_file_path(identifier).exists()

    def list_all(self) -> List[str]:
        """List all stored identifiers."""
        return [f.stem for f in self.base_path.glob("*.json")]

    def cleanup_old(self, max_age_days: int = 30) -> int:
        """Remove files older than specified age."""
        cutoff = datetime.utcnow() - timedelta(days=max_age_days)
        removed = 0

        for file_path in self.base_path.glob("*.json"):
            try:
                mtime = datetime.fromtimestamp(file_path.stat().st_mtime)
                if mtime < cutoff:
                    file_path.unlink()
                    removed += 1
            except (OSError, ValueError):
                continue

        return removed


class SQLiteStorage(StorageBackend):
    """SQLite-based storage backend for threat data."""

    def __init__(self, db_path: str = "./data/threats.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_database()

    def _get_connection(self) -> sqlite3.Connection:
        """Get a database connection."""
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_database(self) -> None:
        """Initialize database schema."""
        conn = self._get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS indicators (
                id TEXT PRIMARY KEY,
                indicator_type TEXT NOT NULL,
                value TEXT NOT NULL,
                confidence INTEGER DEFAULT 50,
                severity TEXT DEFAULT 'medium',
                source TEXT DEFAULT 'unknown',
                first_seen TEXT,
                last_seen TEXT,
                tags TEXT,
                description TEXT,
                created_at TEXT,
                updated_at TEXT
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS clusters (
                id TEXT PRIMARY KEY,
                cluster_type TEXT,
                severity TEXT,
                confidence INTEGER,
                sources TEXT,
                tags TEXT,
                indicator_count INTEGER,
                created_at TEXT,
                updated_at TEXT,
                data TEXT
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS feeds (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                format TEXT,
                url TEXT,
                last_fetch TEXT,
                indicator_count INTEGER DEFAULT 0,
                enabled INTEGER DEFAULT 1
            )
        """)

        cursor.execute("CREATE INDEX IF NOT EXISTS idx_indicators_type ON indicators(indicator_type)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_indicators_value ON indicators(value)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_indicators_severity ON indicators(severity)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_indicators_source ON indicators(source)")

        conn.commit()
        conn.close()

    def save_indicator(self, indicator: ThreatIndicator) -> bool:
        """Save a threat indicator to the database."""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute("""
                INSERT OR REPLACE INTO indicators 
                (id, indicator_type, value, confidence, severity, source,
                 first_seen, last_seen, tags, description, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                indicator.indicator_id,
                indicator.indicator_type,
                indicator.value,
                indicator.confidence,
                indicator.severity,
                indicator.source,
                indicator.first_seen.isoformat() if indicator.first_seen else None,
                indicator.last_seen.isoformat() if indicator.last_seen else None,
                json.dumps(indicator.tags),
                indicator.description,
                datetime.utcnow().isoformat(),
                datetime.utcnow().isoformat(),
            ))

            conn.commit()
            conn.close()
            return True
        except sqlite3.Error as e:
            print(f"SQLiteStorage save_indicator error: {e}")
            return False

    def save_indicators(self, indicators: List[ThreatIndicator]) -> int:
        """Save multiple indicators to the database."""
        count = 0
        for indicator in indicators:
            if self.save_indicator(indicator):
                count += 1
        return count

    def get_indicator(self, indicator_id: str) -> Optional[ThreatIndicator]:
        """Get a single indicator by ID."""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute("SELECT * FROM indicators WHERE id = ?", (indicator_id,))
            row = cursor.fetchone()
            conn.close()

            if row:
                return self._row_to_indicator(row)
            return None
        except sqlite3.Error as e:
            print(f"SQLiteStorage get_indicator error: {e}")
            return None

    def get_indicators(
        self,
        indicator_type: Optional[str] = None,
        severity: Optional[str] = None,
        source: Optional[str] = None,
        limit: int = 1000,
    ) -> List[ThreatIndicator]:
        """Get indicators with optional filters."""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            query = "SELECT * FROM indicators WHERE 1=1"
            params = []

            if indicator_type:
                query += " AND indicator_type = ?"
                params.append(indicator_type)
            if severity:
                query += " AND severity = ?"
                params.append(severity)
            if source:
                query += " AND source = ?"
                params.append(source)

            query += " ORDER BY created_at DESC LIMIT ?"
            params.append(limit)

            cursor.execute(query, params)
            rows = cursor.fetchall()
            conn.close()

            return [self._row_to_indicator(row) for row in rows]
        except sqlite3.Error as e:
            print(f"SQLiteStorage get_indicators error: {e}")
            return []

    def _row_to_indicator(self, row: sqlite3.Row) -> ThreatIndicator:
        """Convert a database row to a ThreatIndicator."""
        return ThreatIndicator(
            indicator_id=row["id"],
            indicator_type=row["indicator_type"],
            value=row["value"],
            confidence=row["confidence"],
            severity=row["severity"],
            source=row["source"],
            first_seen=self._parse_datetime(row["first_seen"]),
            last_seen=self._parse_datetime(row["last_seen"]),
            tags=json.loads(row["tags"]) if row["tags"] else [],
            description=row["description"] or "",
        )

    def _parse_datetime(self, dt_string: Optional[str]) -> Optional[datetime]:
        """Parse datetime string from database."""
        if not dt_string:
            return None
        try:
            return datetime.fromisoformat(dt_string)
        except ValueError:
            return None

    def save_cluster(self, cluster_id: str, cluster_data: Dict[str, Any]) -> bool:
        """Save a threat cluster to the database."""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute("""
                INSERT OR REPLACE INTO clusters
                (id, cluster_type, severity, confidence, sources, tags,
                 indicator_count, created_at, updated_at, data)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                cluster_id,
                cluster_data.get("cluster_type", "unknown"),
                cluster_data.get("severity", "medium"),
                cluster_data.get("confidence", 50),
                json.dumps(cluster_data.get("sources", [])),
                json.dumps(cluster_data.get("tags", [])),
                cluster_data.get("indicator_count", 0),
                cluster_data.get("created_at", datetime.utcnow().isoformat()),
                cluster_data.get("updated_at", datetime.utcnow().isoformat()),
                json.dumps(cluster_data),
            ))

            conn.commit()
            conn.close()
            return True
        except sqlite3.Error as e:
            print(f"SQLiteStorage save_cluster error: {e}")
            return False

    def save_feed(self, feed_id: str, feed_data: Dict[str, Any]) -> bool:
        """Save feed metadata to the database."""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute("""
                INSERT OR REPLACE INTO feeds
                (id, name, format, url, last_fetch, indicator_count, enabled)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                feed_id,
                feed_data.get("name", "unknown"),
                feed_data.get("format", "json"),
                feed_data.get("url", ""),
                feed_data.get("last_fetch"),
                feed_data.get("indicator_count", 0),
                1 if feed_data.get("enabled", True) else 0,
            ))

            conn.commit()
            conn.close()
            return True
        except sqlite3.Error as e:
            print(f"SQLiteStorage save_feed error: {e}")
            return False

    def get_feeds(self) -> List[Dict[str, Any]]:
        """Get all registered feeds."""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute("SELECT * FROM feeds ORDER BY name")
            rows = cursor.fetchall()
            conn.close()

            return [dict(row) for row in rows]
        except sqlite3.Error as e:
            print(f"SQLiteStorage get_feeds error: {e}")
            return []

    def get_statistics(self) -> Dict[str, Any]:
        """Get storage statistics."""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            stats = {}

            cursor.execute("SELECT COUNT(*) FROM indicators")
            stats["total_indicators"] = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM clusters")
            stats["total_clusters"] = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM feeds WHERE enabled = 1")
            stats["active_feeds"] = cursor.fetchone()[0]

            cursor.execute("""
                SELECT indicator_type, COUNT(*) as count 
                FROM indicators 
                GROUP BY indicator_type 
                ORDER BY count DESC
            """)
            stats["by_type"] = {row["indicator_type"]: row["count"] for row in cursor.fetchall()}

            cursor.execute("""
                SELECT severity, COUNT(*) as count 
                FROM indicators 
                GROUP BY severity
            """)
            stats["by_severity"] = {row["severity"]: row["count"] for row in cursor.fetchall()}

            conn.close()
            return stats
        except sqlite3.Error as e:
            print(f"SQLiteStorage get_statistics error: {e}")
            return {}

    def delete(self, identifier: str) -> bool:
        """Delete an indicator by ID."""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()
            cursor.execute("DELETE FROM indicators WHERE id = ?", (identifier,))
            conn.commit()
            conn.close()
            return True
        except sqlite3.Error as e:
            print(f"SQLiteStorage delete error: {e}")
            return False

    def exists(self, identifier: str) -> bool:
        """Check if an indicator exists."""
        return self.get_indicator(identifier) is not None

    def cleanup_old(self, max_age_days: int = 90) -> int:
        """Remove indicators older than specified age."""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cutoff = (datetime.utcnow() - timedelta(days=max_age_days)).isoformat()
            cursor.execute("DELETE FROM indicators WHERE created_at < ?", (cutoff,))
            removed = cursor.rowcount

            conn.commit()
            conn.close()
            return removed
        except sqlite3.Error as e:
            print(f"SQLiteStorage cleanup_old error: {e}")
            return 0


class ThreatStorage:
    """Unified storage interface for threat intelligence data."""

    def __init__(self, backend: Optional[StorageBackend] = None, use_sqlite: bool = True):
        if use_sqlite:
            self.backend = SQLiteStorage()
        elif backend:
            self.backend = backend
        else:
            self.backend = FileStorage()

    def store_indicators(self, indicators: List[ThreatIndicator]) -> int:
        """Store a list of indicators."""
        if isinstance(self.backend, SQLiteStorage):
            return self.backend.save_indicators(indicators)

        count = 0
        for indicator in indicators:
            if self.backend.save(indicator.indicator_id, indicator.to_dict()):
                count += 1
        return count

    def get_indicators(
        self,
        indicator_type: Optional[str] = None,
        severity: Optional[str] = None,
        source: Optional[str] = None,
    ) -> List[ThreatIndicator]:
        """Retrieve indicators with optional filters."""
        if isinstance(self.backend, SQLiteStorage):
            return self.backend.get_indicators(
                indicator_type=indicator_type,
                severity=severity,
                source=source,
            )

        indicators = []
        for identifier in self.backend.list_all():
            data = self.backend.load(identifier)
            if data and data.get("indicator_type") == indicator_type:
                indicators.append(self._dict_to_indicator(data))
        return indicators

    def _dict_to_indicator(self, data: Dict[str, Any]) -> ThreatIndicator:
        """Convert dictionary to ThreatIndicator."""
        return ThreatIndicator(
            indicator_id=data.get("indicator_id", ""),
            indicator_type=data.get("indicator_type", "unknown"),
            value=data.get("value", ""),
            confidence=data.get("confidence", 50),
            severity=data.get("severity", "medium"),
            source=data.get("source", "unknown"),
            first_seen=datetime.fromisoformat(data["first_seen"]) if data.get("first_seen") else None,
            last_seen=datetime.fromisoformat(data["last_seen"]) if data.get("last_seen") else None,
            tags=data.get("tags", []),
            description=data.get("description", ""),
        )

    def get_statistics(self) -> Dict[str, Any]:
        """Get storage statistics."""
        if isinstance(self.backend, SQLiteStorage):
            return self.backend.get_statistics()
        return {"total_indicators": len(self.backend.list_all())}

    def cleanup(self, max_age_days: int = 90) -> int:
        """Clean up old data."""
        return self.backend.cleanup_old(max_age_days)
