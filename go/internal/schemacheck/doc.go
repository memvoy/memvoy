// Package schemacheck validates the schema fixtures in testdata/schemas
// (against every schema version) and testdata/schemas-v2 (against v2) from
// Go, so the Go collector and the Python tooling agree on what every schema
// accepts and rejects (including why).
package schemacheck
