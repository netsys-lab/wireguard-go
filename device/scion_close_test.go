package device

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/snet"

	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/translator/header_parsing"
	pathcache "golang.zx2c4.com/wireguard/translator/pathpool"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

// nopRetriever is a PathRetriever that never returns paths.
type nopRetriever struct{}

func (nopRetriever) RetrievePaths(context.Context, addr.IA, addr.IA) ([]snet.Path, error) {
	return nil, nil
}

// newCloseTestDevice builds a device without SCION state for lifecycle tests.
func newCloseTestDevice() *Device {
	return NewDevice(
		tuntest.NewChannelTUN().TUN(),
		bindtest.NewChannelBinds()[0],
		NewLogger(LogLevelError, ""),
		ScionDeviceConfig{},
	)
}

// TestDeviceCloseClosesPathPool verifies that Device.Close stops the path pool.
func TestDeviceCloseClosesPathPool(t *testing.T) {
	dev := newCloseTestDevice()
	pp := pathcache.NewPathPool(&nopRetriever{}, nil)
	dev.publishSCIONRuntime(nil, pp, NewPendingSCIONQueue(4, time.Second))

	dev.Close()

	if !pp.IsClosed() {
		t.Fatal("path pool must be closed after Device.Close")
	}
}

// TestInitSCIONTwiceFailsFast verifies that a second InitSCION fails before
// creating any SCION resources.
func TestInitSCIONTwiceFailsFast(t *testing.T) {
	dev := newCloseTestDevice()
	defer dev.Close()
	ia := addr.MustParseIA("1-ff00:0:110")
	br := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 30042}
	dev.publishSCIONRuntime(header_parsing.NewTranslator(nil, ia, br, "", nil), nil, nil)

	err := dev.InitSCION(ScionDeviceConfig{Enabled: true, ConfigDir: t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "translator already initialized") {
		t.Fatalf("unexpected error: %v", err)
	}
}
