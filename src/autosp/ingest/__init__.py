"""Scanner ingestion adapters. Scanner content is untrusted data, never instructions."""

from autosp.ingest.sarif import IngestError, IngestResult, parse_sarif

__all__ = ["IngestError", "IngestResult", "parse_sarif"]
