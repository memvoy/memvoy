package verify_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/memvoy/memvoy/go/internal/testledger"
	"github.com/memvoy/memvoy/go/ledger/verify"
)

func BenchmarkExport10k(b *testing.B) {
	l, err := testledger.Generate(10000, nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(l.Export)))
	for i := 0; i < b.N; i++ {
		if _, err := verify.Export(context.Background(), bytes.NewReader(l.Export), verify.Options{}); err != nil {
			b.Fatal(err)
		}
	}
}
