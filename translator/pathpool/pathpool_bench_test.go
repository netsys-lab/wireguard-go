package pathpool

import (
	"context"
	"testing"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/snet"
)

// BenchmarkPathPoolGet measures Get on a pool with 8 paths, without and with one block.
func BenchmarkPathPoolGet(b *testing.B) {
	src, _ := addr.ParseIA("1-ff00:0:110")
	dst, _ := addr.ParseIA("1-ff00:0:111")
	expiry := time.Now().Add(time.Hour)

	paths := make([]snet.Path, 0, 8)
	for i := 1; i <= 8; i++ {
		paths = append(paths, createPath(src, dst, uint64(i), expiry, "127.0.0.1", 30000+i))
	}
	fp := WrapSnetPath(src, dst, paths[3]).Fingerprint

	for _, blocks := range []int{0, 1} {
		name := "blocks0"
		if blocks == 1 {
			name = "blocks1"
		}

		b.Run(name, func(b *testing.B) {
			pp := NewPathPool(nil, noopLog)
			defer pp.Close()
			pp.Add(src, dst, paths)

			if blocks == 1 {
				pp.Block(fp, time.Now().Add(time.Hour), BlockSourceSCMP)
			}

			ctx := context.Background()

			b.ReportAllocs()
			b.ResetTimer()

			for i := 0; i < b.N; i++ {
				if _, err := pp.Get(ctx, src, dst); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
