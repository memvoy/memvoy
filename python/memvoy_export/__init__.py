"""What the customer runs to apply a Memvoy plan (plan and prove, DECISIONS 2026-12-18 ask 5dde7e4f).

Memvoy never writes to a customer's memory store. A rollback or erasure plan is exported as statements
and scripts the customer runs with their own access; Memvoy then proves the result by reading
(`memvoy_connectors` probes). This package holds those statements as strings only: it never connects to
a store and imports no database or HTTP client (tests/test_no_writes.py checks both). It is the only
place outside tests where write statements may appear.
"""
