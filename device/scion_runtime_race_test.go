package device

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"golang.zx2c4.com/wireguard/scionlog"
	"golang.zx2c4.com/wireguard/translator/header_parsing"
)

func TestPublishSCIONRuntimeConcurrentReaders(t *testing.T) {
	noop := func(string, ...any) {}
	device := &Device{
		log:      &Logger{Verbosef: noop, Errorf: noop},
		scionLog: scionlog.NewLogger(noop, noop),
	}
	tr := header_parsing.NewTranslator(nil, addr.MustParseIA("1-64512"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 31002}, "", nil)
	pq := NewPendingSCIONQueue(4, time.Second)
	src := addr.MustParseIA("1-64512")
	dst := addr.MustParseIA("1-64513")

	const rounds = 100
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			device.publishSCIONRuntime(tr, nil, pq)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			_, _ = device.SCIONInfoJSON()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			device.OnPathReady(src, dst)
		}
	}()
	wg.Wait()
}
