// Package ledger implements Memvoy's tamper-evident ledger format: RFC 8785
// canonical JSON, salted payload hashes, chained entry hashes, the RFC 6962
// compact range and C2SP signed-note checkpoints (design §7).
//
// It is public so that anyone can verify a ledger export without trusting
// Memvoy. The implementation arrives with issue #3.
package ledger
