"""Store writers for memvoy-executor only (design 3 process boundaries, 10.1 `ConnectorWriter`).

Nothing in `memvoy`, `memvoy_connectors` or memvoy-data imports this package: the data plane holds
read-only credentials and never even constructs a writer. Each writer takes its own write credentials.
"""
