# Threat Intelligence Aggregator

A Python-based threat intelligence aggregation and correlation system for unified security analysis.

## Description

The Threat Intelligence Aggregator collects threat indicators from multiple feeds, normalizes them into a common format, correlates related indicators to identify campaigns and attack patterns, and stores the results for further analysis.

### Key Features

- **Multi-format Support**: Parse JSON, CSV, STIX 2.x, and YAML threat feeds
- **Automatic Format Detection**: Auto-detect feed format when not specified
- **Indicator Correlation**: Identify related threats across feeds using multiple correlation rules
- **Threat Clustering**: Group related indicators into actionable threat clusters
- **Persistent Storage**: SQLite-based storage for indicators, clusters, and feed metadata
- **Priority Scoring**: Automatic severity and confidence boosting for correlated threats

## Installation

### Requirements

- Python 3.8 or higher
- pip package manager

### Install Dependencies

```bash
pip install -r requirements.txt
```

### Install as Package

```bash
pip install -e .
```

Or run directly from the project directory.

## Usage

### Command Line Interface

```bash
# Process a single feed file
python -m threat_intel_aggregator.main -f myfeed:MyFeed:json:threats.json

# Process multiple feeds
python -m threat_intel_aggregator.main \
    -f feed1:FeedOne:json:feed1.json \
    -f feed2:FeedTwo:csv:feed2.csv \
    -o results.json --store

# Use configuration file
python -m threat_intel_aggregator.main -c config.yaml -o output.json

# Show storage statistics
python -m threat_intel_aggregator.main --stats

# Summary only (no storage)
python -m threat_intel_aggregator.main -f feed:Name:json:data.json --summary
```

### Command Line Options

| Option | Description |
|--------|-------------|
| `-c, --config` | Path to configuration file (JSON or YAML) |
| `-f, --feed` | Feed specification: `id:name:format:path` |
| `-o, --output` | Output file for results (JSON format) |
| `--format` | Feed format: json, csv, stix, yaml, auto (default) |
| `--summary` | Print summary only, skip storage |
| `--store` | Store results in SQLite database |
| `--stats` | Show storage statistics |

### Feed Specification Format

```
id:name:format:file_path
```

- `id`: Unique identifier for the feed
- `name`: Human-readable feed name
- `format`: json, csv, stix, yaml, or auto
- `file_path`: Path to the feed file

### Python API

```python
from threat_intel_aggregator import ThreatIntelAggregator, ThreatIndicator

# Create aggregator instance
aggregator = ThreatIntelAggregator()

# Register feeds
aggregator.register_feed(
    feed_id="alienvault-otx",
    name="AlienVault OTX",
    feed_format="json",
    file_path="feeds/otx.json"
)

# Process all registered feeds
stats = aggregator.process()
print(f"Processed {stats['total_indicators']} indicators")

# Get high priority threats
high_priority = aggregator.get_high_priority_threats()
for cluster in high_priority:
    print(f"Cluster {cluster.cluster_id}: {cluster.severity}")

# Store results
aggregator.store_results()

# Export to file
aggregator.export_results("threat_report.json")
```

### Working with Individual Components

```python
from threat_intel_aggregator import (
    JSONFeedParser,
    ThreatCorrelator,
    ThreatStorage,
    ThreatIndicator
)

# Parse a feed directly
parser = JSONFeedParser("my-feed")
with open("threats.json") as f:
    indicators = parser.parse(f.read())

# Correlate indicators
correlator = ThreatCorrelator()
clusters = correlator.correlate(indicators)

# Get statistics
stats = correlator.get_statistics()
print(f"Created {stats['total_clusters']} clusters")

# Store indicators
storage = ThreatStorage()
storage.store_indicators(indicators)
```

## How It Works

### Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    ThreatIntelAggregator                     │
├─────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐  │
│  │ FeedParser  │  │ Correlator  │  │     Storage         │  │
│  │             │  │             │  │                     │  │
│  │ - JSON      │  │ - Rules     │  │ - SQLite            │  │
│  │ - CSV       │  │ - Clusters  │  │ - File (JSON)       │  │
│  │ - STIX      │  │ - Scoring   │  │                     │  │
│  │ - YAML      │  │             │  │                     │  │
│  └─────────────┘  └─────────────┘  └─────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

### Feed Parsing

The aggregator supports multiple threat intelligence formats:

1. **JSON**: Array or object with `indicators`/`threats`/`data` key
2. **CSV**: Header row with `type`, `value`, `severity`, `confidence`, `tags`
3. **STIX 2.x**: Bundle format with indicator objects containing patterns
4. **YAML**: List of indicator objects

Each parser normalizes indicators to a common `ThreatIndicator` structure.

### Correlation Rules

The correlator applies multiple rules to identify related threats:

| Rule | Description | Severity Boost |
|------|-------------|----------------|
| Same Value | Identical indicators across feeds | +15 |
| Same Subnet | IPs in same /24 subnet | +10 |
| Same Domain Family | Domains sharing registered domain | +12 |
| Common Tags | Indicators with shared tags | +8 |
| Temporal Proximity | Indicators reported within 24h | +5 |

### Threat Clusters

Correlated indicators are grouped into clusters with:

- Unique cluster ID
- Cluster type (campaign, multi-vector, malware, apt, generic)
- Aggregated severity and confidence scores
- Source tracking
- Tag aggregation

### Storage

Indicators and clusters are stored in SQLite with:

- Full-text searchable fields
- Indexes on type, value, severity, and source
- Feed metadata tracking
- Statistics aggregation

## Project Structure

```
threat-intel-aggregator/
├── README.md
├── requirements.txt
├── threat_intel_aggregator/
│   ├── __init__.py          # Package exports
│   ├── main.py              # CLI entry point
│   ├── feed_parser.py       # Feed parsing logic
│   ├── correlator.py        # Correlation engine
│   └── storage.py           # Storage backends
└── tests/
    ├── __init__.py
    └── test_aggregator.py   # Unit tests
```

## Running Tests

```bash
# Run all tests
python -m pytest tests/

# Or using unittest
python -m unittest discover tests/

# Run specific test class
python -m unittest tests.test_aggregator.TestThreatCorrelator
```

## Example Feed Formats

### JSON Feed

```json
[
  {
    "type": "ipv4",
    "value": "192.168.1.100",
    "severity": "high",
    "confidence": 85,
    "tags": ["botnet", "c2"],
    "description": "Known C2 server"
  }
]
```

### CSV Feed

```csv
type,value,severity,confidence,tags,description
ipv4,192.168.1.100,high,85,botnet;c2,Known C2 server
domain,malware.example.com,critical,95,malware,Malware distribution
```

### STIX 2.x Feed

```json
{
  "type": "bundle",
  "objects": [
    {
      "type": "indicator",
      "id": "indicator--xxx",
      "pattern": "[ipv4-addr:value = '192.168.1.100']",
      "confidence": 85,
      "labels": ["malicious-activity"]
    }
  ]
}
```

## License

MIT License
