/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/snet"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/flow"
	"golang.zx2c4.com/wireguard/ratelimiter"
	"golang.zx2c4.com/wireguard/rwcancel"
	"golang.zx2c4.com/wireguard/scionlog"
	daemon "golang.zx2c4.com/wireguard/translator/daemon"
	"golang.zx2c4.com/wireguard/translator/header_parsing"
	"golang.zx2c4.com/wireguard/translator/pathpolicy"
	pathcache "golang.zx2c4.com/wireguard/translator/pathpool"
	"golang.zx2c4.com/wireguard/tun"
)

type Device struct {
	state struct {
		// state holds the device's state. It is accessed atomically.
		// Use the device.deviceState method to read it.
		// device.deviceState does not acquire the mutex, so it captures only a snapshot.
		// During state transitions, the state variable is updated before the device itself.
		// The state is thus either the current state of the device or
		// the intended future state of the device.
		// For example, while executing a call to Up, state will be deviceStateUp.
		// There is no guarantee that that intended future state of the device
		// will become the actual state; Up can fail.
		// The device can also change state multiple times between time of check and time of use.
		// Unsynchronized uses of state must therefore be advisory/best-effort only.
		state atomic.Uint32 // actually a deviceState, but typed uint32 for convenience
		// stopping blocks until all inputs to Device have been closed.
		stopping sync.WaitGroup
		// mu protects state changes.
		sync.Mutex
	}

	net struct {
		stopping sync.WaitGroup
		sync.RWMutex
		bind          conn.Bind // bind interface
		netlinkCancel *rwcancel.RWCancel
		port          uint16 // listening port
		fwmark        uint32 // mark value (0 = disabled)
		brokenRoaming bool
	}

	staticIdentity struct {
		sync.RWMutex
		privateKey NoisePrivateKey
		publicKey  NoisePublicKey
	}

	peers struct {
		sync.RWMutex // protects keyMap
		keyMap       map[NoisePublicKey]*Peer
	}

	rate struct {
		underLoadUntil atomic.Int64
		limiter        ratelimiter.Ratelimiter
	}

	allowedips    AllowedIPs
	indexTable    IndexTable
	cookieChecker CookieChecker

	pathPool   atomic.Pointer[pathcache.PathPool]
	translator atomic.Pointer[header_parsing.Translator]

	// failover holds the active failover configuration; nil means defaults (all on).
	failover atomic.Pointer[FailoverConfig]

	// scionState holds the SCION start and policy state for SCIONInfo and a
	// policy reload that arrived before the start.
	scionState scionStatusBox

	// scionRetriever owns the standalone SCION connector behind pathPool.
	// It is closed in Close() so a tunnel restart does not leak it.
	scionRetriever *daemon.SciondRetriever

	pool struct {
		inboundElementsContainer  *WaitPool
		outboundElementsContainer *WaitPool
		messageBuffers            *WaitPool
		inboundElements           *WaitPool
		outboundElements          *WaitPool
	}

	queue struct {
		encryption *outboundQueue
		decryption *inboundQueue
		handshake  *handshakeQueue
	}

	tun struct {
		device tun.Device
		mtu    atomic.Int32
	}

	ipcMutex sync.RWMutex
	closed   chan struct{}
	log      *Logger
	scionLog *scionlog.Logger
	// scionErrThrottle limits repeated per-packet error logs of the SCION path.
	scionErrThrottle *scionlog.Throttle
	flowManager      *flow.Manager
	pendingSCION     atomic.Pointer[PendingSCIONQueue]

	scionFlowMu     sync.RWMutex
	scionFlowStates map[flow.ID]SCIONEgressState
	scionFlowIndex  map[SCIONFlowKey]map[flow.ID]struct{}
	scmpInfoIndex   map[SCMPInfoKey]map[flow.ID]struct{}
	flowOverrideMu  sync.RWMutex
	flowOverrides   map[flow.ID]string

	// scionPathChoices holds per flow how the data path last chose its path
	// (guarded by scionFlowMu).
	scionPathChoices map[flow.ID]header_parsing.PathChoice
	// scionFlowPaths holds per flow the path of its last full path choice,
	// which later packets take without a new choice while it is valid
	// (guarded by scionFlowMu).
	scionFlowPaths map[flow.ID]header_parsing.FlowPath

	// flowEvents reports new flows to the Android side (see flow_events.go).
	flowEvents flowEventState

	// flowPolicy holds new flows until the app names their app_match IDs
	// (see scion_flow_policy.go).
	flowPolicy flowPolicyState

	// packetIDCounter is a monotonic counter for SCION packet correlation.
	// It is assigned only to SCION-mapped egress packets accepted from TUN
	// and is preserved through pending queue, flush, and WireGuard outbound.
	packetIDCounter atomic.Uint64
}

// deviceState represents the state of a Device.
// There are three states: down, up, closed.
// Transitions:
//
//	down -----+
//	  ↑↓      ↓
//	  up -> closed
type deviceState uint32

//go:generate go run golang.org/x/tools/cmd/stringer -type deviceState -trimprefix=deviceState
const (
	deviceStateDown deviceState = iota
	deviceStateUp
	deviceStateClosed
)

// deviceState returns device.state.state as a deviceState
// See those docs for how to interpret this value.
func (device *Device) deviceState() deviceState {
	return deviceState(device.state.state.Load())
}

// isClosed reports whether the device is closed (or is closing).
// See device.state.state comments for how to interpret this value.
func (device *Device) isClosed() bool {
	return device.deviceState() == deviceStateClosed
}

// isUp reports whether the device is up (or is attempting to come up).
// See device.state.state comments for how to interpret this value.
func (device *Device) isUp() bool {
	return device.deviceState() == deviceStateUp
}

// NextPacketID returns the next monotonic packet ID for SCION correlation.
// It is safe for concurrent use.
func (device *Device) NextPacketID() uint64 {
	return device.packetIDCounter.Add(1)
}

// Must hold device.peers.Lock()
func removePeerLocked(device *Device, peer *Peer, key NoisePublicKey) {
	// stop routing and processing of packets
	device.allowedips.RemoveByPeer(peer)
	peer.Stop()

	// remove from peer map
	delete(device.peers.keyMap, key)
}

// changeState attempts to change the device state to match want.
func (device *Device) changeState(want deviceState) (err error) {
	device.state.Lock()
	defer device.state.Unlock()
	old := device.deviceState()
	if old == deviceStateClosed {
		// once closed, always closed
		device.log.Verbosef("Interface closed, ignored requested state %s", want)
		return nil
	}
	switch want {
	case old:
		return nil
	case deviceStateUp:
		device.state.state.Store(uint32(deviceStateUp))
		err = device.upLocked()
		if err == nil {
			break
		}
		fallthrough // up failed; bring the device all the way back down
	case deviceStateDown:
		device.state.state.Store(uint32(deviceStateDown))
		errDown := device.downLocked()
		if err == nil {
			err = errDown
		}
	}
	device.log.Verbosef("Interface state was %s, requested %s, now %s", old, want, device.deviceState())
	return
}

// upLocked attempts to bring the device up and reports whether it succeeded.
// The caller must hold device.state.mu and is responsible for updating device.state.state.
func (device *Device) upLocked() error {
	if err := device.BindUpdate(); err != nil {
		device.log.Errorf("Unable to update bind: %v", err)
		return err
	}

	// The IPC set operation waits for peers to be created before calling Start() on them,
	// so if there's a concurrent IPC set request happening, we should wait for it to complete.
	device.ipcMutex.Lock()
	defer device.ipcMutex.Unlock()

	device.peers.RLock()
	for _, peer := range device.peers.keyMap {
		peer.Start()
		if peer.persistentKeepaliveInterval.Load() > 0 {
			peer.SendKeepalive()
		}
	}
	device.peers.RUnlock()
	return nil
}

// downLocked attempts to bring the device down.
// The caller must hold device.state.mu and is responsible for updating device.state.state.
func (device *Device) downLocked() error {
	err := device.BindClose()
	if err != nil {
		device.log.Errorf("Bind close failed: %v", err)
	}

	device.peers.RLock()
	for _, peer := range device.peers.keyMap {
		peer.Stop()
	}
	device.peers.RUnlock()
	return err
}

func (device *Device) Up() error {
	return device.changeState(deviceStateUp)
}

func (device *Device) Down() error {
	return device.changeState(deviceStateDown)
}

func (device *Device) IsUnderLoad() bool {
	// check if currently under load
	now := time.Now()
	underLoad := len(device.queue.handshake.c) >= QueueHandshakeSize/8
	if underLoad {
		device.rate.underLoadUntil.Store(now.Add(UnderLoadAfterTime).UnixNano())
		return true
	}
	// check if recently under load
	return device.rate.underLoadUntil.Load() > now.UnixNano()
}

func (device *Device) SetPrivateKey(sk NoisePrivateKey) error {
	// lock required resources

	device.staticIdentity.Lock()
	defer device.staticIdentity.Unlock()

	if sk.Equals(device.staticIdentity.privateKey) {
		return nil
	}

	device.peers.Lock()
	defer device.peers.Unlock()

	lockedPeers := make([]*Peer, 0, len(device.peers.keyMap))
	for _, peer := range device.peers.keyMap {
		peer.handshake.mutex.RLock()
		lockedPeers = append(lockedPeers, peer)
	}

	// remove peers with matching public keys

	publicKey := sk.publicKey()
	for key, peer := range device.peers.keyMap {
		if peer.handshake.remoteStatic.Equals(publicKey) {
			peer.handshake.mutex.RUnlock()
			removePeerLocked(device, peer, key)
			peer.handshake.mutex.RLock()
		}
	}

	// update key material

	device.staticIdentity.privateKey = sk
	device.staticIdentity.publicKey = publicKey
	device.cookieChecker.Init(publicKey)

	// do static-static DH pre-computations

	expiredPeers := make([]*Peer, 0, len(device.peers.keyMap))
	for _, peer := range device.peers.keyMap {
		handshake := &peer.handshake
		handshake.precomputedStaticStatic, _ = device.staticIdentity.privateKey.sharedSecret(handshake.remoteStatic)
		expiredPeers = append(expiredPeers, peer)
	}

	for _, peer := range lockedPeers {
		peer.handshake.mutex.RUnlock()
	}
	for _, peer := range expiredPeers {
		peer.ExpireCurrentKeypairs()
	}

	return nil
}

func NewDevice(tunDevice tun.Device, bind conn.Bind, logger *Logger, scionConfig ScionDeviceConfig) *Device {
	device := new(Device)
	device.state.state.Store(uint32(deviceStateDown))
	device.closed = make(chan struct{})
	device.log = logger
	device.flowManager = flow.NewManager()
	device.initFlowEvents()
	device.net.bind = bind
	device.tun.device = tunDevice

	// Initialize SCION logger before any SCION work so that init
	// messages can be routed through it.
	device.scionLog = scionlog.NewLogger(logger.Verbosef, logger.Errorf)
	device.scionErrThrottle = scionlog.NewThrottle(60*time.Second, 256)
	if scionConfig.LogConfig != nil {
		device.scionLog.SetConfig(*scionConfig.LogConfig)
	}

	// Emit effective configuration log once at startup.
	// Android-specific log config is applied later in InitSCION().
	scionlog.LogEffectiveConfig(device.scionLog, "default", true)

	if scionConfig.Enabled {
		device.scionLog.Infof(scionlog.ComponentInit, "SCION requested, deferred init")
	} else {
		device.scionLog.Infof(scionlog.ComponentInit, "SCION disabled at device creation")
	}

	mtu, err := device.tun.device.MTU()
	if err != nil {
		device.log.Errorf("Trouble determining MTU, assuming default: %v", err)
		mtu = DefaultMTU
	}
	device.tun.mtu.Store(int32(mtu))
	device.peers.keyMap = make(map[NoisePublicKey]*Peer)
	device.rate.limiter.Init()
	device.indexTable.Init()

	device.PopulatePools()

	// create queues

	device.queue.handshake = newHandshakeQueue()
	device.queue.encryption = newOutboundQueue()
	device.queue.decryption = newInboundQueue()

	// start workers

	cpus := runtime.NumCPU()
	device.state.stopping.Wait()
	device.queue.encryption.wg.Add(cpus) // One for each RoutineHandshake
	for i := 0; i < cpus; i++ {
		go device.RoutineEncryption(i + 1)
		go device.RoutineDecryption(i + 1)
		go device.RoutineHandshake(i + 1)
	}

	device.state.stopping.Add(1)      // RoutineReadFromTUN
	device.queue.encryption.wg.Add(1) // RoutineReadFromTUN
	go device.RoutineReadFromTUN()
	go device.RoutineTUNEventReader()

	return device
}

// We want the Bootstrapping for SCION to happen through the tunnel, so we need to create the device before we fetch and use it to create translator.
// So we need a Function for the device, that creates the translator and does all that afterwards, Would that be called from the main.go?
//
// InitSCION creates the SCION retriever, path pool and translator and publishes
// them on the device. It does nothing if SCION is disabled. It fails before
// creating anything if the device is closed or SCION is already initialized,
// and closes the retriever and the path pool if it aborts after creating them.
// It records the start as one attempt in the SCION status (ready or failed);
// a start that fails because the device is closed or SCION already runs
// leaves the status as it was.
func (device *Device) InitSCION(scionConfig ScionDeviceConfig) error {
	if !scionConfig.Enabled {
		return device.initSCIONAttempt(scionConfig)
	}
	prev := device.scionStatusSnapshot()
	device.startAttempt(1)
	err := device.initSCIONAttempt(scionConfig)
	var skipped startSkippedError
	switch {
	case err == nil:
		device.startReady()
	case errors.As(err, &skipped):
		device.restoreStartStatus(prev)
	default:
		device.startFailed(err)
	}
	return err
}

// startSkippedError is returned by initSCIONAttempt when it does not start
// because the device is closed or SCION already runs.
type startSkippedError string

func (e startSkippedError) Error() string { return string(e) }

// initSCIONAttempt does the work of InitSCION without recording it in the
// SCION status; the retry loop records its attempts itself.
func (device *Device) initSCIONAttempt(scionConfig ScionDeviceConfig) error {
	if !scionConfig.Enabled {
		device.scionLog.Infof(scionlog.ComponentInit, "SCION disabled")
		return nil
	}

	if scionConfig.ConfigDir == "" {
		device.scionLog.Errorf(scionlog.ComponentInit, "SCION init failed: enabled but no config dir")
		return fmt.Errorf("SCION init failed: enabled but no config dir")
	}

	// Fail fast before any SCION resources are created.
	device.ipcMutex.RLock()
	closed, initialized := device.isClosed(), device.scionTranslator() != nil
	device.ipcMutex.RUnlock()
	if closed {
		device.scionLog.Errorf(scionlog.ComponentInit, "SCION init failed: device is closed")
		return startSkippedError("SCION init failed: device is closed")
	}
	if initialized {
		device.scionLog.Errorf(scionlog.ComponentInit, "SCION init failed: translator already initialized")
		return startSkippedError("SCION init failed: translator already initialized")
	}

	// Apply Android-provided log configuration if present.
	// This is called later than NewDevice(); the device already owns the TUN,
	// peers, translator, PathPool, and egress pipeline.
	if scionConfig.LogConfig != nil {
		device.scionLog.SetConfig(*scionConfig.LogConfig)
		scionlog.LogEffectiveConfig(device.scionLog, "android-build-config", true)
	}

	localIA, err := loadLocalIAFromTopology(scionConfig.ConfigDir)
	if err != nil {
		device.scionLog.Errorf(scionlog.ComponentInit, "SCION init failed: could not load local IA from topology: %v", err)
		return fmt.Errorf("SCION init failed: could not load local IA from topology: %w", err)
	}

	brAddr, err := loadBRAddrFromTopology(scionConfig.ConfigDir)
	if err != nil {
		device.scionLog.Errorf(scionlog.ComponentInit, "SCION init failed: could not load BR address from topology: %v", err)
		return fmt.Errorf("SCION init failed: could not load BR address from topology: %w", err)
	}

	dispatchedPorts, err := loadDispatchedPortsFromTopology(scionConfig.ConfigDir)
	if err != nil {
		device.scionLog.Errorf(scionlog.ComponentInit, "SCION init failed: could not load dispatched_ports from topology: %v", err)
		return fmt.Errorf("SCION init failed: could not load dispatched_ports from topology: %w", err)
	}

	retriever, err := daemon.NewSciondRetriever(scionConfig.ConfigDir, device.scionLog)
	if err != nil {
		device.scionLog.Errorf(scionlog.ComponentInit, "SCION init failed: %v", err)
		return fmt.Errorf("SCION init failed: %w", err)
	}

	pathPool := pathcache.NewPathPool(retriever, device.scionLog)

	interfaceName := scionConfig.InterfaceName

	pendingSCION := NewPendingSCIONQueue(64, 40*time.Second)
	translator := header_parsing.NewTranslator(pathPool, localIA, brAddr, interfaceName, device.scionLog)
	translator.SetDispatchedPorts(dispatchedPorts)

	// Set explicitly configured addresses (Android path).
	// These bypass net.InterfaceByName which is unavailable on Android.
	if scionConfig.LocalIPv4.IsValid() {
		translator.SetConfiguredIPv4(scionConfig.LocalIPv4)
	}
	if scionConfig.LocalIPv6.IsValid() {
		translator.SetConfiguredIPv6(scionConfig.LocalIPv6)
	}

	// Determine address source for structured logging.
	addressSource := "interface-lookup"
	if scionConfig.LocalIPv4.IsValid() || scionConfig.LocalIPv6.IsValid() {
		addressSource = "android-config"
	}
	device.scionLog.Infof(scionlog.ComponentInit,
		"[SCION-INIT-CONFIG] interfaceName=%s localIPv4=%s localIPv6=%s addressSource=%s",
		interfaceName,
		scionConfig.LocalIPv4,
		scionConfig.LocalIPv6,
		addressSource,
	)
	device.scionLog.Infof(scionlog.ComponentInit,
		"[SCION-INIT-CONFIG] dispatched_ports=%d-%d valid=%v localIA=%s brAddr=%s",
		dispatchedPorts.Start,
		dispatchedPorts.End,
		dispatchedPorts.Valid,
		localIA,
		brAddr,
	)

	device.ipcMutex.Lock()
	defer device.ipcMutex.Unlock()

	if device.isClosed() {
		_ = retriever.Close()
		pathPool.Close()
		device.scionLog.Errorf(scionlog.ComponentInit, "SCION init failed: device is closed")
		return startSkippedError("SCION init failed: device is closed")
	}

	if device.scionTranslator() != nil {
		_ = retriever.Close()
		pathPool.Close()
		device.scionLog.Errorf(scionlog.ComponentInit, "SCION init failed: translator already initialized")
		return startSkippedError("SCION init failed: translator already initialized")
	}

	device.applyInitPolicy(scionConfig, translator)

	translator.SetPathOverrideResolver(device.resolvePathOverride)

	device.scionRetriever = retriever
	failoverCfg := scionConfig.Failover
	device.failover.Store(&failoverCfg)
	pathPool.SetRefreshCallback(device.OnPathReady)
	device.publishSCIONRuntime(translator, pathPool, pendingSCION)

	device.scionLog.Infof(scionlog.ComponentInit,
		"SCION init success: configDir=%s localIA=%s brAddr=%s",
		scionConfig.ConfigDir,
		localIA,
		brAddr,
	)

	return nil
}

// publishSCIONRuntime makes the SCION runtime objects visible to the packet
// paths. The translator is published last, so a reader that sees it also
// sees the path pool and the pending queue.
func (device *Device) publishSCIONRuntime(tr *header_parsing.Translator, pp *pathcache.PathPool, pq *PendingSCIONQueue) {
	device.pathPool.Store(pp)
	device.pendingSCION.Store(pq)
	device.translator.Store(tr)
}

// scionTranslator returns the published SCION translator or nil.
func (device *Device) scionTranslator() *header_parsing.Translator {
	return device.translator.Load()
}

// scionPathPool returns the published SCION path pool or nil.
func (device *Device) scionPathPool() *pathcache.PathPool {
	return device.pathPool.Load()
}

// scionPending returns the published pending SCION queue or nil.
func (device *Device) scionPending() *PendingSCIONQueue {
	return device.pendingSCION.Load()
}

// BatchSize returns the BatchSize for the device as a whole which is the max of
// the bind batch size and the tun batch size. The batch size reported by device
// is the size used to construct memory pools, and is the allowed batch size for
// the lifetime of the device.
func (device *Device) BatchSize() int {
	size := device.net.bind.BatchSize()
	dSize := device.tun.device.BatchSize()
	if size < dSize {
		size = dSize
	}
	return size
}

func (device *Device) LookupPeer(pk NoisePublicKey) *Peer {
	device.peers.RLock()
	defer device.peers.RUnlock()

	return device.peers.keyMap[pk]
}

func (device *Device) RemovePeer(key NoisePublicKey) {
	device.peers.Lock()
	defer device.peers.Unlock()
	// stop peer and remove from routing

	peer, ok := device.peers.keyMap[key]
	if ok {
		removePeerLocked(device, peer, key)
	}
}

func (device *Device) RemoveAllPeers() {
	device.peers.Lock()
	defer device.peers.Unlock()

	for key, peer := range device.peers.keyMap {
		removePeerLocked(device, peer, key)
	}

	device.peers.keyMap = make(map[NoisePublicKey]*Peer)
}

// Close shuts the device down: it closes the TUN device, removes all peers,
// stops the workers and closes the SCION retriever and path pool, if any.
// Calling Close on an already closed device does nothing.
func (device *Device) Close() {
	device.state.Lock()
	defer device.state.Unlock()
	device.ipcMutex.Lock()
	defer device.ipcMutex.Unlock()
	if device.isClosed() {
		return
	}
	device.state.state.Store(uint32(deviceStateClosed))
	device.log.Verbosef("Device closing")

	device.tun.device.Close()
	device.downLocked()

	// Remove peers before closing queues,
	// because peers assume that queues are active.
	device.RemoveAllPeers()

	// We kept a reference to the encryption and decryption queues,
	// in case we started any new peers that might write to them.
	// No new peers are coming; we are done with these queues.
	device.queue.encryption.wg.Done()
	device.queue.decryption.wg.Done()
	device.queue.handshake.wg.Done()
	device.state.stopping.Wait()

	device.rate.limiter.Close()

	if device.scionRetriever != nil {
		if err := device.scionRetriever.Close(); err != nil {
			device.log.Verbosef("SCION connector close failed: %v", err)
		}
		device.scionRetriever = nil
	}

	if pp := device.scionPathPool(); pp != nil {
		pp.Close()
	}

	device.log.Verbosef("Device closed")
	close(device.closed)
}

func (device *Device) Wait() chan struct{} {
	return device.closed
}

func (device *Device) SendKeepalivesToPeersWithCurrentKeypair() {
	if !device.isUp() {
		return
	}

	device.peers.RLock()
	for _, peer := range device.peers.keyMap {
		peer.keypairs.RLock()
		sendKeepalive := peer.keypairs.current != nil && !peer.keypairs.current.created.Add(RejectAfterTime).Before(time.Now())
		peer.keypairs.RUnlock()
		if sendKeepalive {
			peer.SendKeepalive()
		}
	}
	device.peers.RUnlock()
}

// closeBindLocked closes the device's net.bind.
// The caller must hold the net mutex.
func closeBindLocked(device *Device) error {
	var err error
	netc := &device.net
	if netc.netlinkCancel != nil {
		netc.netlinkCancel.Cancel()
	}
	if netc.bind != nil {
		err = netc.bind.Close()
	}
	netc.stopping.Wait()
	return err
}

func (device *Device) Bind() conn.Bind {
	device.net.Lock()
	defer device.net.Unlock()
	return device.net.bind
}

func (device *Device) BindSetMark(mark uint32) error {
	device.net.Lock()
	defer device.net.Unlock()

	// check if modified
	if device.net.fwmark == mark {
		return nil
	}

	// update fwmark on existing bind
	device.net.fwmark = mark
	if device.isUp() && device.net.bind != nil {
		if err := device.net.bind.SetMark(mark); err != nil {
			return err
		}
	}

	// clear cached source addresses
	device.peers.RLock()
	for _, peer := range device.peers.keyMap {
		peer.markEndpointSrcForClearing()
	}
	device.peers.RUnlock()

	return nil
}

func (device *Device) BindUpdate() error {
	device.net.Lock()
	defer device.net.Unlock()

	// close existing sockets
	if err := closeBindLocked(device); err != nil {
		return err
	}

	// open new sockets
	if !device.isUp() {
		return nil
	}

	// bind to new port
	var err error
	var recvFns []conn.ReceiveFunc
	netc := &device.net

	recvFns, netc.port, err = netc.bind.Open(netc.port)
	if err != nil {
		netc.port = 0
		return err
	}

	netc.netlinkCancel, err = device.startRouteListener(netc.bind)
	if err != nil {
		netc.bind.Close()
		netc.port = 0
		return err
	}

	// set fwmark
	if netc.fwmark != 0 {
		err = netc.bind.SetMark(netc.fwmark)
		if err != nil {
			return err
		}
	}

	// clear cached source addresses
	device.peers.RLock()
	for _, peer := range device.peers.keyMap {
		peer.markEndpointSrcForClearing()
	}
	device.peers.RUnlock()

	// start receiving routines
	device.net.stopping.Add(len(recvFns))
	device.queue.decryption.wg.Add(len(recvFns)) // each RoutineReceiveIncoming goroutine writes to device.queue.decryption
	device.queue.handshake.wg.Add(len(recvFns))  // each RoutineReceiveIncoming goroutine writes to device.queue.handshake
	batchSize := netc.bind.BatchSize()
	for _, fn := range recvFns {
		go device.RoutineReceiveIncoming(batchSize, fn)
	}

	device.log.Verbosef("UDP bind has been updated")
	return nil
}

func (device *Device) BindClose() error {
	device.net.Lock()
	err := closeBindLocked(device)
	device.net.Unlock()
	return err
}

func (device *Device) lookupPeerForPacket(packet []byte) *Peer {
	if len(packet) < 1 {
		return nil
	}

	version := packet[0] >> 4
	var dstIP []byte

	switch version {
	case 4:
		if len(packet) < 20 {
			return nil
		}
		dstIP = packet[IPv4offsetDst : IPv4offsetDst+net.IPv4len]
	case 6:
		if len(packet) < 40 {
			return nil
		}
		dstIP = packet[IPv6offsetDst : IPv6offsetDst+net.IPv6len]
	default:
		return nil
	}

	device.log.Verbosef("[LOOKUP] Looking up peer for IP: %s", net.IP(dstIP).String())
	peer := device.allowedips.Lookup(dstIP)
	if peer != nil {
		device.log.Verbosef("[LOOKUP] Found peer for IP %s", net.IP(dstIP).String())
	} else {
		device.log.Verbosef("[LOOKUP] No peer found for IP %s", net.IP(dstIP).String())
	}
	return peer
}

// FlowSnapshots returns an immutable sorted snapshot of all tracked flows.
// Returns nil if the device has no FlowManager (should not happen in normal operation).
func (device *Device) FlowSnapshots() []flow.Snapshot {
	if device.flowManager == nil {
		return nil
	}
	return device.flowManager.Snapshot()
}

// SCIONPathsForFlow returns the cached SCION paths and the policy state of a
// flow as the data path decided them for the flow's latest packet: the paths
// of the policy that applies (all paths without a policy), the policy name,
// mode, source and selector, the path of the flow and the path in use
// (EffectiveFingerprint, empty if the policy blocks the flow, then with the
// block reason). A flow that waits for
// the app's answer is pending and blocked with the reason waiting_for_app,
// without paths. With a policy loaded but no packet decided yet, the state
// is pending. Paths marked broken are listed last with BrokenSince and
// BlockReason; a manual override is listed even if the policy forbids it.
// Without a decision, the path in use is the override or the first listed
// path, and an override on a broken path shows as stale while an unmarked
// path exists.
func (device *Device) SCIONPathsForFlow(flowID flow.ID) FlowPathsResult {
	pathPool := device.scionPathPool()
	if device.flowManager == nil || pathPool == nil {
		return FlowPathsResult{Error: "tunnel_not_running"}
	}

	snap, ok := device.flowManager.GetByID(flowID)
	if !ok {
		return FlowPathsResult{FlowID: uint64(flowID), Error: "flow_not_found"}
	}
	if snap.EgressKind != flow.EgressSCION {
		return FlowPathsResult{FlowID: uint64(flowID), Error: "not_scion_flow"}
	}

	state, ok := device.getSCIONEgress(flowID)
	if !ok {
		return FlowPathsResult{FlowID: uint64(flowID), Error: "scion_state_unavailable"}
	}

	if device.flowWaiting(flowID) {
		// No packet of the flow has been sent: it waits for the app's answer.
		res := FlowPathsResult{
			FlowID:            uint64(flowID),
			State:             FlowPathsPending,
			Paths:             []FlowPathDTO{},
			PolicyMode:        PolicyBlocked,
			PolicyBlockReason: BlockReasonWaitingForApp,
			OverrideState:     OverrideInactive,
		}
		if ofp := device.flowOverride(flowID); ofp != "" {
			// Set, but no path is in use.
			res.OverrideState, res.OverrideFingerprint = OverrideStale, ofp
		}
		return res
	}

	paths := pathPool.GetCached(state.SrcIA, state.DstIA)
	if paths == nil {
		switch pathPool.GetStatus(state.SrcIA, state.DstIA) {
		case pathcache.PathStatusPending:
			pathPool.RefreshAsync(state.SrcIA, state.DstIA, "flow-tap")
			return FlowPathsResult{FlowID: uint64(flowID), State: FlowPathsPending}
		case pathcache.PathStatusError:
			return FlowPathsResult{FlowID: uint64(flowID), State: FlowPathsError, Error: "path_lookup_failed"}
		default:
			return FlowPathsResult{FlowID: uint64(flowID), State: FlowPathsEmpty}
		}
	}

	// The policy decision is the one the data path made for the latest packet
	// of the flow; the display does not decide again. It lists the paths of
	// the policy that applies (the failover policy after a failover).
	choice, decided := device.pathChoice(flowID)
	if !decided {
		if tr := device.scionTranslator(); tr != nil && tr.PolicyEngine() != nil {
			// A policy is loaded, but no packet of the flow has been through
			// the path lookup yet.
			return FlowPathsResult{FlowID: uint64(flowID), State: FlowPathsPending}
		}
	}
	policyEngine := choice.Engine
	selectedPaths := paths
	if policyEngine != nil {
		selectedPaths = policyEngine.PathsForPolicy(choice.Decision.ActivePolicyName, paths)
	}

	device.flowOverrideMu.RLock()
	ofp, hasOverride := device.flowOverrides[flowID]
	device.flowOverrideMu.RUnlock()

	// If manual override is active, ensure the overridden path is present in selectedPaths
	// so the user sees it selected and it is not falsely marked as stale if filtered by policy.
	if hasOverride && ofp != "" {
		found := false
		for _, p := range selectedPaths {
			if p.Fingerprint == ofp {
				found = true
				break
			}
		}
		if !found {
			for _, p := range paths {
				if p.Fingerprint == ofp {
					selectedPaths = append([]pathcache.CachedPath{p}, selectedPaths...)
					break
				}
			}
		}
	}

	// Broken paths are listed after the unmarked ones, so that the first entry is
	// the path the data path uses (PathPool.Get leaves broken paths out).
	selectedPaths, blockInfo := orderBlockedLast(pathPool, selectedPaths)

	dtos := make([]FlowPathDTO, 0, len(selectedPaths))
	for _, p := range selectedPaths {
		dto := pathToDTO(p)
		if b := blockInfo[p.Fingerprint]; b.blocked {
			dto.BrokenSince = b.since.UTC().Format(time.RFC3339)
			dto.BlockReason = string(b.src)
		}
		dtos = append(dtos, dto)
	}

	var policyMode PolicyMode = PolicyNone
	var policyName, activePolicyName, policySource, blockReason, selector string
	var policyFallback bool
	if policyEngine != nil {
		policyName = choice.Decision.PolicyName
		if choice.Decision.FromApp {
			policySource = PolicySourceApp
		}
		switch choice.Decision.SelectionReason {
		case pathpolicy.ReasonPrimary:
			selector = pathpolicy.SelectorName(choice.Decision.Selector)
			if choice.Decision.PolicyName == "default" || choice.Decision.PolicyName == "" {
				policyMode = PolicyDefault
			} else {
				policyMode = PolicyConfigured
			}
			policyFallback = false
		case pathpolicy.ReasonFailover:
			selector = pathpolicy.SelectorName(choice.Decision.Selector)
			policyMode = PolicyFailover
			policyFallback = true
			activePolicyName = choice.Decision.ActivePolicyName
		case pathpolicy.ReasonBlockedFallback:
			// Blocked is its own state, not a fallback to other paths.
			policyMode = PolicyBlocked
			activePolicyName = choice.Decision.ActivePolicyName
			blockReason = BlockReasonNoPath
		}
	}

	// The path in use is the one the data path chose for the latest packet;
	// none if the policy blocks the flow. Without a decision, or if that path
	// has gone from the pool since, it is the path the data path takes next.
	var effectiveFingerprint string
	switch {
	case decided && choice.Fingerprint == "":
		// Blocked by the policy: no path is in use.
	case decided && listsPath(dtos, choice.Fingerprint):
		effectiveFingerprint = choice.Fingerprint
	case len(dtos) > 0:
		idx := device.currentPathIndex(flowID, selectedPaths)
		if hasOverride && blockInfo[ofp].blocked &&
			!blockInfo[selectedPaths[0].Fingerprint].blocked {
			// The data path does not use a broken override path; the override shows as stale.
			idx = 0
		}
		if idx < 0 || idx >= len(dtos) {
			idx = 0
		}
		effectiveFingerprint = dtos[idx].Fingerprint
	}

	overrideState := OverrideInactive
	var overrideFingerprint string
	if hasOverride {
		overrideFingerprint = ofp
		overrideState = OverrideActive
		if effectiveFingerprint != ofp {
			overrideState = OverrideStale
		}
	}

	return FlowPathsResult{
		FlowID:                uint64(flowID),
		State:                 FlowPathsReady,
		Paths:                 dtos,
		PolicyName:            policyName,
		PolicyMode:            policyMode,
		PolicyFallbackApplied: policyFallback,
		ActivePolicyName:      activePolicyName,
		PolicySource:          policySource,
		PolicyBlockReason:     blockReason,
		Selector:              selector,
		SelectorFingerprint:   choice.SelectorFingerprint,
		OverrideState:         overrideState,
		OverrideFingerprint:   overrideFingerprint,
		EffectiveFingerprint:  effectiveFingerprint,
	}
}

// pathBlock is the broken state of one path as reported by PathPool.BrokenSince.
type pathBlock struct {
	blocked bool
	since   time.Time
	src     pathcache.BlockSource
}

// orderBlockedLast returns a copy of paths with paths marked broken moved behind the
// unmarked ones (each group keeps its order), and the broken state per fingerprint.
// paths is not modified. The map holds entries only for paths marked broken.
func orderBlockedLast(pool *pathcache.PathPool, paths []pathcache.CachedPath) (
	[]pathcache.CachedPath, map[string]pathBlock,
) {
	info := make(map[string]pathBlock)
	ordered := make([]pathcache.CachedPath, 0, len(paths))
	var blocked []pathcache.CachedPath

	for _, p := range paths {
		if since, src, ok := pool.BrokenSince(p.Src, p.Dst, p.Fingerprint); ok {
			info[p.Fingerprint] = pathBlock{blocked: true, since: since, src: src}
			blocked = append(blocked, p)
			continue
		}
		ordered = append(ordered, p)
	}

	return append(ordered, blocked...), info
}

// listsPath reports whether paths contains the path with fingerprint fp.
func listsPath(paths []FlowPathDTO, fp string) bool {
	for _, p := range paths {
		if p.Fingerprint == fp {
			return true
		}
	}
	return false
}

// Errors returned by SetFlowPathOverride. Their texts are the codes the
// frontend receives, so they contain no quotes or other decoration.
var (
	ErrOverrideFlowNotFound       = errors.New("flow_not_found")
	ErrOverrideNotSCION           = errors.New("not_scion_flow")
	ErrOverrideNotMapped          = errors.New("not_mapped_flow")
	ErrOverrideNoSCIONState       = errors.New("scion_state_unavailable")
	ErrOverrideUnknownFingerprint = errors.New("unknown_fingerprint")
	ErrOverrideNotRunning         = errors.New("tunnel_not_running")
)

// SetFlowPathOverride sets a manual override for a flow to use the path
// identified by the given fingerprint. The override persists until explicitly
// cleared with ClearFlowPathOverride.
//
// It is stored only if the flow exists, uses SCION egress, is a mapped SCION
// flow with a remembered IA pair, and the fingerprint is in the path cache for
// that IA pair. Checks run in this order: empty fingerprint ("empty
// fingerprint"), missing flow manager or path pool (ErrOverrideNotRunning),
// unknown flow (ErrOverrideFlowNotFound), non-SCION egress
// (ErrOverrideNotSCION), non-mapped traffic class (ErrOverrideNotMapped),
// missing IA state (ErrOverrideNoSCIONState), unknown fingerprint
// (ErrOverrideUnknownFingerprint). A path marked broken is unmarked and used at once.
func (device *Device) SetFlowPathOverride(flowID flow.ID, fingerprint string) error {
	if fingerprint == "" {
		return fmt.Errorf("empty fingerprint")
	}
	pool := device.scionPathPool()
	if device.flowManager == nil || pool == nil {
		return ErrOverrideNotRunning
	}
	snap, ok := device.flowManager.GetByID(flowID)
	if !ok {
		return ErrOverrideFlowNotFound
	}
	if snap.EgressKind != flow.EgressSCION {
		return ErrOverrideNotSCION
	}
	if snap.TrafficClass != flow.ClassMappedSCION {
		return ErrOverrideNotMapped
	}
	state, ok := device.getSCIONEgress(flowID)
	if !ok {
		return ErrOverrideNoSCIONState
	}
	known := false
	for _, cp := range pool.GetCached(state.SrcIA, state.DstIA) {
		if cp.Fingerprint == fingerprint {
			known = true
			break
		}
	}
	if !known {
		return ErrOverrideUnknownFingerprint
	}
	device.flowOverrideMu.Lock()
	defer device.flowOverrideMu.Unlock()
	if device.flowOverrides == nil {
		device.flowOverrides = make(map[flow.ID]string)
	}
	device.flowOverrides[flowID] = fingerprint
	pool.ClearBroken(state.SrcIA, state.DstIA, fingerprint)
	if device.scionLog != nil {
		device.scionLog.Debugf(scionlog.ComponentPath,
			"[OVERRIDE] set flowID=%d fingerprint=%s", flowID, fingerprint)
	}
	return nil
}

// ClearFlowPathOverride removes any manual override for the given flow.
func (device *Device) ClearFlowPathOverride(flowID flow.ID) {
	device.flowOverrideMu.Lock()
	defer device.flowOverrideMu.Unlock()
	delete(device.flowOverrides, flowID)
	if device.scionLog != nil {
		device.scionLog.Debugf(scionlog.ComponentPath,
			"[OVERRIDE] cleared flowID=%d", flowID)
	}
}

// ReloadPathPolicy reads a policy file from disk and delegates to
// ReloadPathPolicyFromJSON to validate and atomically update the Translator's
// policy engine at runtime. Passing an empty policyFilePath clears the policy engine.
func (device *Device) ReloadPathPolicy(policyFilePath string) error {
	if policyFilePath == "" {
		return device.ReloadPathPolicyFromJSON(nil)
	}
	data, err := os.ReadFile(policyFilePath)
	if err != nil {
		return fmt.Errorf("read path policy file %s: %w", policyFilePath, err)
	}
	return device.ReloadPathPolicyFromJSON(data)
}

// ReloadPathPolicyFromJSON parses and validates raw scitra-policy.json bytes
// and atomically updates the Translator's policy engine at runtime. Passing
// an empty slice clears the policy engine (falls back to first-valid). Before
// the SCION start it keeps the policy for the start and returns
// ErrPolicyPending; the last reload before the start wins. An invalid policy
// returns an error and changes neither the policy in effect nor a pending
// one; the error shows as policy load error.
func (device *Device) ReloadPathPolicyFromJSON(policyJSON []byte) error {
	var newEngine *pathpolicy.Engine
	if len(policyJSON) > 0 {
		pf, err := pathpolicy.ParsePolicyFile(policyJSON)
		if err != nil {
			err = fmt.Errorf("parse path policy JSON: %w", err)
			device.setPolicyLoadError(err, false)
			return err
		}
		eng, err := pathpolicy.NewEngine(pf)
		if err != nil {
			err = fmt.Errorf("create path policy engine: %w", err)
			device.setPolicyLoadError(err, false)
			return err
		}
		newEngine = eng
	}

	device.ipcMutex.RLock()
	defer device.ipcMutex.RUnlock()

	if device.isClosed() {
		return fmt.Errorf("device is closed")
	}
	tr := device.scionTranslator()
	if tr == nil {
		device.setPendingPolicy(newEngine)
		device.scionLog.Infof(scionlog.ComponentInit,
			"[PATHPOLICY] policy kept until SCION has started (enabled=%v)", newEngine != nil)
		return ErrPolicyPending
	}

	tr.SetPolicyEngine(newEngine)
	device.setPolicyApplied(newEngine != nil)
	device.scionLog.Infof(scionlog.ComponentInit, "[PATHPOLICY] dynamically reloaded policy engine (enabled=%v)", newEngine != nil)
	return nil
}

// RefreshActivePaths triggers an immediate control-plane refresh for all
// known/active SCION IA pairs in the PathPool.
func (device *Device) RefreshActivePaths() error {
	device.ipcMutex.RLock()
	if device.isClosed() {
		device.ipcMutex.RUnlock()
		return fmt.Errorf("device is closed")
	}
	pathPool := device.scionPathPool()
	device.ipcMutex.RUnlock()

	if pathPool == nil {
		return fmt.Errorf("SCION pathPool not initialized")
	}

	// Ensure all active flows in scionFlowStates are registered in PathPool
	// and trigger non-blocking control-plane refreshes for all known IA pairs.
	device.scionFlowMu.RLock()
	states := make([]SCIONEgressState, 0, len(device.scionFlowStates))
	for _, st := range device.scionFlowStates {
		states = append(states, st)
	}
	device.scionFlowMu.RUnlock()

	for _, st := range states {
		if st.SrcIA != 0 && st.DstIA != 0 && st.SrcIA != st.DstIA {
			pathPool.RefreshAsync(st.SrcIA, st.DstIA, "manual-frontend-refresh")
		}
	}

	pathPool.RefreshKnownPairs("manual-frontend-refresh")
	return nil
}

// currentPathIndex returns the index of the current path within the given slice.
// When a manual override is active and the override fingerprint matches a known
// path, that path's index is returned. If the override fingerprint is not found
// among the current paths (stale override), index 0 is returned as fallback.
// When no override is set, the first-valid strategy (paths[0]) is used.
func (device *Device) currentPathIndex(flowID flow.ID, paths []pathcache.CachedPath) int {
	device.flowOverrideMu.RLock()
	fp, hasOverride := device.flowOverrides[flowID]
	device.flowOverrideMu.RUnlock()

	if hasOverride {
		for i, p := range paths {
			if p.Fingerprint == fp {
				return i
			}
		}
		// Override fingerprint not found in current paths — caller
		// will set OverrideState = STALE. Return 0 as fallback.
		return 0
	}
	return 0
}

// pathToDTO converts a cached SCION path into the FlowPathDTO shown in the UI
// (fingerprint, next hop, expiry, MTU, interfaces and optional metadata such as
// latency, bandwidth and geo information).
func pathToDTO(p pathcache.CachedPath) FlowPathDTO {
	dto := FlowPathDTO{
		Fingerprint: p.Fingerprint,
		NextHop:     formatUDPAddr(p.NextHop),
	}
	if !p.Expiry.IsZero() {
		dto.Expiry = p.Expiry.Format(time.RFC3339Nano)
	}

	meta := p.Path.Metadata()
	if meta == nil {
		dto.Display = p.Fingerprint
		return dto
	}

	mtu := meta.MTU
	dto.MTU = &mtu
	dto.Display = buildPathDisplay(meta.Interfaces)
	dto.Interfaces = make([]string, len(meta.Interfaces))
	for i, iface := range meta.Interfaces {
		dto.Interfaces[i] = iface.String()
	}

	if len(meta.Latency) > 0 {
		dto.LatencyMicros = make([]int64, len(meta.Latency))
		for i, l := range meta.Latency {
			dto.LatencyMicros[i] = l.Microseconds()
		}
		if isComplete := allNonNegative(dto.LatencyMicros); isComplete {
			var total int64
			for _, v := range dto.LatencyMicros {
				total += v
			}
			dto.TotalLatencyMicros = &total
			latComplete := true
			dto.LatencyComplete = &latComplete
		} else {
			latComplete := false
			dto.LatencyComplete = &latComplete
		}
	}

	if len(meta.Bandwidth) > 0 {
		dto.BandwidthKbps = make([]uint64, len(meta.Bandwidth))
		for i, bw := range meta.Bandwidth {
			dto.BandwidthKbps[i] = bw / 1000
		}
		if isComplete := allPositive(dto.BandwidthKbps); isComplete {
			var min uint64 = dto.BandwidthKbps[0]
			for _, v := range dto.BandwidthKbps[1:] {
				if v < min {
					min = v
				}
			}
			dto.BottleneckKbps = &min
			bwComplete := true
			dto.BandwidthComplete = &bwComplete
		} else {
			bwComplete := false
			dto.BandwidthComplete = &bwComplete
		}
	}

	ifaces := len(meta.Interfaces)
	if ifaces > 1 {
		dto.InterAsLinks = ifaces - 1
	}

	if len(meta.Geo) > 0 {
		dto.Geo = make([]GeoDTO, len(meta.Geo))
		for i, g := range meta.Geo {
			dto.Geo[i] = GeoDTO{
				Latitude:  float64(g.Latitude),
				Longitude: float64(g.Longitude),
				Address:   g.Address,
			}
		}
	}
	if len(meta.LinkType) > 0 {
		dto.LinkType = make([]string, len(meta.LinkType))
		for i, lt := range meta.LinkType {
			dto.LinkType[i] = lt.String()
		}
	}
	if len(meta.InternalHops) > 0 {
		dto.InternalHops = make([]uint32, len(meta.InternalHops))
		copy(dto.InternalHops, meta.InternalHops)
	}
	if len(meta.Notes) > 0 {
		dto.Notes = make([]string, len(meta.Notes))
		copy(dto.Notes, meta.Notes)
	}

	return dto
}

func allNonNegative(vals []int64) bool {
	for _, v := range vals {
		if v < 0 {
			return false
		}
	}
	return true
}

func allPositive(vals []uint64) bool {
	for _, v := range vals {
		if v == 0 {
			return false
		}
	}
	return true
}

func buildPathDisplay(ifaces []snet.PathInterface) string {
	if len(ifaces) == 0 {
		return ""
	}
	var lastIA addr.IA
	var parts []string
	for _, iface := range ifaces {
		if iface.IA == lastIA {
			continue
		}
		parts = append(parts, iface.IA.String())
		lastIA = iface.IA
	}
	return strings.Join(parts, " → ")
}

func formatUDPAddr(a *net.UDPAddr) string {
	if a == nil {
		return ""
	}
	return a.String()
}

// resolvePathOverride returns the path fingerprint set through SetFlowPathOverride for the flow
// that the IP packet pkt belongs to. It returns "" when there is no flow manager, when the packet
// metadata cannot be parsed, when no known flow matches or when the flow has no override. The
// IA arguments are unused.
func (device *Device) resolvePathOverride(pkt []byte, srcIA, dstIA addr.IA) string {
	flowID, ok := device.flowIDForPacket(pkt)
	if !ok {
		return ""
	}
	device.flowOverrideMu.RLock()
	defer device.flowOverrideMu.RUnlock()
	if device.flowOverrides == nil {
		return ""
	}
	return device.flowOverrides[flowID]
}

// flowIDForPacket returns the ID of the known flow the IP packet pkt belongs
// to. ok is false without a flow manager, if the packet metadata cannot be
// parsed, or if no known flow matches.
func (device *Device) flowIDForPacket(pkt []byte) (id flow.ID, ok bool) {
	if device.flowManager == nil {
		return 0, false
	}
	md, err := flow.ParsePacketMetadata(pkt)
	if err != nil {
		return 0, false
	}
	snap, ok := device.flowManager.GetByMetadata(md)
	if !ok {
		return 0, false
	}
	return snap.ID, true
}
