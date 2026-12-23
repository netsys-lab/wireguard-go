/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	//"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/slayers"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/flow"
	"golang.zx2c4.com/wireguard/scionlog"
	"golang.zx2c4.com/wireguard/translator/header_parsing"
	"golang.zx2c4.com/wireguard/translator/pathpool"
	"golang.zx2c4.com/wireguard/tun"
)

// ipToNetipAddr converts a net.IP to netip.Addr, unmapping IPv4-in-IPv6 so IPv4
// addresses compare equal to their 4-byte form. Invalid input yields the zero Addr.
func ipToNetipAddr(ip net.IP) netip.Addr {
	if ip4 := ip.To4(); ip4 != nil {
		var b [4]byte
		copy(b[:], ip4)
		return netip.AddrFrom4(b)
	}
	if ip16 := ip.To16(); ip16 != nil {
		var b [16]byte
		copy(b[:], ip16)
		return netip.AddrFrom16(b)
	}
	return netip.Addr{}
}

/* Outbound flow
 *
 * 1. TUN queue
 * 2. Routing (sequential)
 * 3. Nonce assignment (sequential)
 * 4. Encryption (parallel)
 * 5. Transmission (sequential)
 *
 * The functions in this file occur (roughly) in the order in
 * which the packets are processed.
 *
 * Locking, Producers and Consumers
 *
 * The order of packets (per peer) must be maintained,
 * but encryption of packets happen out-of-order:
 *
 * The sequential consumers will attempt to take the lock,
 * workers release lock when they have completed work (encryption) on the packet.
 *
 * If the element is inserted into the "encryption queue",
 * the content is preceded by enough "junk" to contain the transport header
 * (to allow the construction of transport messages in-place)
 */

type QueueOutboundElement struct {
	buffer   *[MaxMessageSize]byte // slice holding the packet data
	packet   []byte                // slice of "buffer" (always!)
	nonce    uint64                // nonce for encryption
	keypair  *Keypair              // keypair for encryption
	peer     *Peer                 // related peer
	PacketID uint64                // SCION packet correlation ID (0 = not traced)
}

type QueueOutboundElementsContainer struct {
	sync.Mutex
	elems []*QueueOutboundElement
}

func (device *Device) NewOutboundElement() *QueueOutboundElement {
	elem := device.GetOutboundElement()
	elem.buffer = device.GetMessageBuffer()
	elem.nonce = 0
	// keypair and peer were cleared (if necessary) by clearPointers.
	return elem
}

// clearPointers clears elem fields that contain pointers.
// This makes the garbage collector's life easier and
// avoids accidentally keeping other objects around unnecessarily.
// It also reduces the possible collateral damage from use-after-free bugs.
func (elem *QueueOutboundElement) clearPointers() {
	elem.buffer = nil
	elem.packet = nil
	elem.keypair = nil
	elem.peer = nil
	elem.PacketID = 0
}

/* Queues a keepalive if no packets are queued for peer
 */
func (peer *Peer) SendKeepalive() {
	if len(peer.queue.staged) == 0 && peer.isRunning.Load() {
		elem := peer.device.NewOutboundElement()
		elemsContainer := peer.device.GetOutboundElementsContainer()
		elemsContainer.elems = append(elemsContainer.elems, elem)
		select {
		case peer.queue.staged <- elemsContainer:
			peer.device.log.Verbosef("%v - Sending keepalive packet", peer)
		default:
			peer.device.PutMessageBuffer(elem.buffer)
			peer.device.PutOutboundElement(elem)
			peer.device.PutOutboundElementsContainer(elemsContainer)
		}
	}
	peer.SendStagedPackets()
}

func (peer *Peer) SendHandshakeInitiation(isRetry bool) error {
	if !isRetry {
		peer.timers.handshakeAttempts.Store(0)
	}

	peer.handshake.mutex.RLock()
	if time.Since(peer.handshake.lastSentHandshake) < RekeyTimeout {
		peer.handshake.mutex.RUnlock()
		return nil
	}
	peer.handshake.mutex.RUnlock()

	peer.handshake.mutex.Lock()
	if time.Since(peer.handshake.lastSentHandshake) < RekeyTimeout {
		peer.handshake.mutex.Unlock()
		return nil
	}
	peer.handshake.lastSentHandshake = time.Now()
	peer.handshake.mutex.Unlock()

	peer.device.log.Verbosef("%v - Sending handshake initiation", peer)

	msg, err := peer.device.CreateMessageInitiation(peer)
	if err != nil {
		peer.device.log.Errorf("%v - Failed to create initiation message: %v", peer, err)
		return err
	}

	var buf [MessageInitiationSize]byte
	writer := bytes.NewBuffer(buf[:0])
	binary.Write(writer, binary.LittleEndian, msg)
	packet := writer.Bytes()
	peer.cookieGenerator.AddMacs(packet)

	peer.timersAnyAuthenticatedPacketTraversal()
	peer.timersAnyAuthenticatedPacketSent()

	err = peer.SendBuffers([][]byte{packet})
	if err != nil {
		peer.device.log.Errorf("%v - Failed to send handshake initiation: %v", peer, err)
	}
	peer.timersHandshakeInitiated()

	return err
}

func (peer *Peer) SendHandshakeResponse() error {
	peer.handshake.mutex.Lock()
	peer.handshake.lastSentHandshake = time.Now()
	peer.handshake.mutex.Unlock()

	peer.device.log.Verbosef("%v - Sending handshake response", peer)

	response, err := peer.device.CreateMessageResponse(peer)
	if err != nil {
		peer.device.log.Errorf("%v - Failed to create response message: %v", peer, err)
		return err
	}

	var buf [MessageResponseSize]byte
	writer := bytes.NewBuffer(buf[:0])
	binary.Write(writer, binary.LittleEndian, response)
	packet := writer.Bytes()
	peer.cookieGenerator.AddMacs(packet)

	err = peer.BeginSymmetricSession()
	if err != nil {
		peer.device.log.Errorf("%v - Failed to derive keypair: %v", peer, err)
		return err
	}

	peer.timersSessionDerived()
	peer.timersAnyAuthenticatedPacketTraversal()
	peer.timersAnyAuthenticatedPacketSent()

	// TODO: allocation could be avoided
	err = peer.SendBuffers([][]byte{packet})
	if err != nil {
		peer.device.log.Errorf("%v - Failed to send handshake response: %v", peer, err)
	}
	return err
}

func (device *Device) SendHandshakeCookie(initiatingElem *QueueHandshakeElement) error {
	device.log.Verbosef("Sending cookie response for denied handshake message for %v", initiatingElem.endpoint.DstToString())

	sender := binary.LittleEndian.Uint32(initiatingElem.packet[4:8])
	reply, err := device.cookieChecker.CreateReply(initiatingElem.packet, sender, initiatingElem.endpoint.DstToBytes())
	if err != nil {
		device.log.Errorf("Failed to create cookie reply: %v", err)
		return err
	}

	var buf [MessageCookieReplySize]byte
	writer := bytes.NewBuffer(buf[:0])
	binary.Write(writer, binary.LittleEndian, reply)
	// TODO: allocation could be avoided
	device.net.bind.Send([][]byte{writer.Bytes()}, initiatingElem.endpoint)
	return nil
}

func (peer *Peer) keepKeyFreshSending() {
	keypair := peer.keypairs.Current()
	if keypair == nil {
		return
	}
	nonce := keypair.sendNonce.Load()
	if nonce > RekeyAfterMessages || (keypair.isInitiator && time.Since(keypair.created) > RekeyAfterTime) {
		peer.SendHandshakeInitiation(false)
	}
}

// RoutineReadFromTUN reads outgoing packets from the TUN device (egress).
// For every packet it
//  1. classifies it (plain IP, mapped SCION fc00::/8, native SCION),
//  2. records/updates the flow via flowManager.ObserveTx and, for SCION,
//     registers the IA pair and wire tuple for later ingress matching,
//  3. translates mapped SCION packets (or queues them while paths are pending),
//  4. looks up the WireGuard peer and hands the packet to the encryption queue.
//
// This is the only place where flows are created in production.
func (device *Device) RoutineReadFromTUN() {
	defer func() {
		device.log.Verbosef("Routine: TUN reader - stopped")
		device.state.stopping.Done()
		device.queue.encryption.wg.Done()
	}()

	device.log.Verbosef("Routine: TUN reader - started")

	var (
		batchSize   = device.BatchSize()
		readErr     error
		elems       = make([]*QueueOutboundElement, batchSize)
		bufs        = make([][]byte, batchSize)
		elemsByPeer = make(map[*Peer]*QueueOutboundElementsContainer, batchSize)
		count       = 0
		sizes       = make([]int, batchSize)
		offset      = MessageTransportHeaderSize
	)

	for i := range elems {
		elems[i] = device.NewOutboundElement()
		bufs[i] = elems[i].buffer[:]
	}

	defer func() {
		for _, elem := range elems {
			if elem != nil {
				device.PutMessageBuffer(elem.buffer)
				device.PutOutboundElement(elem)
			}
		}
	}()

	for {
		// read packets from TUN
		count, readErr = device.tun.device.Read(bufs, sizes, offset)

		//write byte length into sizes[i]
		for i := 0; i < count; i++ {
			if sizes[i] < 1 {
				continue
			}

			elem := elems[i]
			//create a window elem.packet over just the valid bytes
			pkt := bufs[i][offset : offset+sizes[i]]

			elem.packet = pkt
			scionTr := device.scionTranslator()

			// lookup peer
			var peer *Peer
			packetID := device.NextPacketID()
			device.scionLog.Debugf(scionlog.ComponentEgressLifecycle, "[SCION-EGRESS] packetId=%d event=accepted bytes=%d", packetID, len(pkt))
			switch elem.packet[0] >> 4 {
			case 4:
				if len(elem.packet) < ipv4.HeaderLen {
					continue
				}
				dst := elem.packet[IPv4offsetDst : IPv4offsetDst+net.IPv4len]
				peer = device.allowedips.Lookup(dst)
				// Check for native SCION outer before normal IP flow creation
				egressClass := flow.TrafficClass(header_parsing.ClassifyEgress(pkt))
				// Checkpoint A — classification (non-plain only)
				if egressClass != flow.ClassPlainIP {
					if ptb := checkAndGeneratePTB(pkt); ptb != nil {
						device.scionLog.Debugf(scionlog.ComponentEgressLifecycle, "[SCION-EGRESS] IPv4 MTU exceeded, dropping packet and sending PTB len=%d", len(pkt))
						ptbBuf := make([]byte, offset+len(ptb))
						copy(ptbBuf[offset:], ptb)
						if _, err := device.tun.device.Write([][]byte{ptbBuf}, offset); err != nil {
							device.log.Errorf("Failed to write PTB to TUN: %v", err)
						}
						continue
					}
					ihl := int(pkt[0]&0x0f) * 4
					var outerSrc, outerDst string
					if len(pkt) >= 20 && ihl >= 20 && len(pkt) >= ihl+4 {
						srcIP := net.IP(pkt[12:16]).String()
						dstIP := net.IP(pkt[16:20]).String()
						srcPort := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
						dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
						outerSrc = srcIP + ":" + strconv.Itoa(int(srcPort))
						outerDst = dstIP + ":" + strconv.Itoa(int(dstPort))
					} else {
						outerSrc = "unknown"
						outerDst = "unknown"
					}
					classStr := "unknown"
					switch egressClass {
					case flow.ClassNativeSCION:
						classStr = "native"
					case flow.ClassMappedSCION:
						classStr = "mapped"
					}
					device.scionLog.Debugf(scionlog.ComponentEgressLifecycle, "[SCION-EGRESS] class=%s outer=%s->%s len=%d", classStr, outerSrc, outerDst, len(pkt))
				}
				if egressClass == flow.ClassNativeSCION {
					// Native SCION over IPv4: extract tuple, register flow
					if device.flowManager != nil {
						if tup, err := header_parsing.ExtractSCIONTuple(pkt); err == nil {
							md := flow.PacketMetadata{
								IPVersion:    4,
								Protocol:     tup.Protocol,
								Source:       flow.Endpoint{Addr: tup.SrcHost, Port: tup.SrcPort},
								Destination:  flow.Endpoint{Addr: tup.DstHost, Port: tup.DstPort},
								SrcIA:        tup.SrcIA.String(),
								DstIA:        tup.DstIA.String(),
								TrafficClass: flow.ClassNativeSCION,
							}
							// EgressKind scion for native
							md = withOuterSocketTuple(md, pkt)
							snap, created := device.flowManager.ObserveTx(md, len(pkt), "scion")
							if created {
								device.log.Verbosef("Flow created: id=%d egress=%s class=native protocol=%s", snap.ID, snap.EgressKind, snap.ProtocolName())
							}
							device.scionLog.Debugf(scionlog.ComponentFlow, "[SCION-FLOW] register flow=%d class=native scion=%s,%s:%d -> %s,%s:%d", snap.ID, tup.SrcIA, tup.SrcHost.String(), tup.SrcPort, tup.DstIA, tup.DstHost.String(), tup.DstPort)
							device.rememberSCIONFlow(snap.ID, tup.Protocol, tup.SrcIA, tup.DstIA, tup.SrcHost, tup.DstHost, tup.SrcPort, tup.DstPort)
							// Native egress still needs SCIONEgressState for path UI if needed
							device.rememberSCIONEgress(snap.ID, tup.SrcIA, tup.DstIA)
						} else {
							// Try SCMP informational (Traceroute/Echo) before generic fallback
							scmpInfo, scmpErr := header_parsing.ExtractSCMPInfo(pkt)
							if scmpErr == nil && !scmpInfo.IsError {
								// Checkpoint B — SCMP parsed success
								familyStr := "unknown"
								switch scmpInfo.Family {
								case header_parsing.SCMPFamilyTraceroute:
									familyStr = "traceroute"
								case header_parsing.SCMPFamilyEcho:
									familyStr = "echo"
								}
								typeStr := "request"
								if scmpInfo.Type == slayers.SCMPTypeTracerouteReply || scmpInfo.Type == slayers.SCMPTypeEchoReply {
									typeStr = "reply"
								}
								device.scionLog.Debugf(scionlog.ComponentEgressLifecycle, "[SCION-EGRESS] SCMP parsed family=%s type=%s id=%d seq=%d", familyStr, typeStr, scmpInfo.Identifier, scmpInfo.Sequence)
								md := flow.PacketMetadata{
									IPVersion:    4,
									Protocol:     flow.ProtocolSCMP,
									Source:       flow.Endpoint{Addr: scmpInfo.SrcHost, Port: scmpInfo.Identifier},
									Destination:  flow.Endpoint{Addr: scmpInfo.DstHost, Port: scmpInfo.Identifier},
									SrcIA:        scmpInfo.SrcIA.String(),
									DstIA:        scmpInfo.DstIA.String(),
									TrafficClass: flow.ClassNativeSCION,
								}
								md = withOuterSocketTuple(md, pkt)
								snap, created := device.flowManager.ObserveTx(md, len(pkt), "scion")
								// Checkpoint C — Flow after ObserveTx
								device.scionLog.Debugf(scionlog.ComponentFlow, "[SCION-FLOW] flow=%d class=native egress=scion protocol=SCMP", snap.ID)
								if created {
									device.log.Verbosef("Flow created: id=%d egress=%s class=native SCMP", snap.ID, snap.EgressKind)
								}
								device.rememberSCMPInfo(snap.ID, scmpInfo.Family, scmpInfo.SrcIA, scmpInfo.SrcHost, scmpInfo.Identifier, scmpInfo.Sequence)
								// Checkpoint D — index registration
								device.scionLog.Debugf(scionlog.ComponentFlow, "[SCION-FLOW] register flow=%d protocol=SCMP family=%s id=%d seq=%d", snap.ID, familyStr, scmpInfo.Identifier, scmpInfo.Sequence)
								device.rememberSCIONEgress(snap.ID, scmpInfo.SrcIA, scmpInfo.DstIA)
							} else {
								if scmpErr != nil {
									// Checkpoint B — SCMP parse-failed
									device.scionLog.Debugf(scionlog.ComponentEgressLifecycle, "[SCION-EGRESS] SCMP parse-failed err=%v", scmpErr)
								}
								if md, err := flow.ParsePacketMetadata(pkt); err == nil {
									md.TrafficClass = flow.ClassNativeSCION
									snap, created := device.flowManager.ObserveTx(md, len(pkt), "scion")
									if created {
										device.log.Verbosef("Flow created: id=%d egress=%s class=native", snap.ID, snap.EgressKind)
									}
									_ = snap
									_ = created
								}
							}
						}
					}
				} else if device.flowManager != nil {
					if md, err := flow.ParsePacketMetadata(pkt); err == nil {
						md.TrafficClass = flow.ClassPlainIP
						if snap, created := device.flowManager.ObserveTx(md, len(pkt), "ip"); created {
							device.log.Verbosef(
								"Flow created: id=%d egress=%s protocol=%s endpoint_a=%s endpoint_b=%s tx_packets=%d tx_bytes=%d",
								snap.ID, snap.EgressKind, snap.ProtocolName(),
								snap.EndpointA, snap.EndpointB,
								snap.TxPackets, snap.TxBytes,
							)
						}
					} else {
						device.scionLog.Debugf(scionlog.ComponentFlow, "[FLOW] event=parse-failed egress=ip err=%v packetLen=%d ipVersion=4", err, len(pkt))
					}
				}

			case 6:
				if len(elem.packet) < ipv6.HeaderLen {
					continue
				}
				dst := elem.packet[IPv6offsetDst : IPv6offsetDst+net.IPv6len]

				dstIP := net.IP(dst)
				peer = device.allowedips.Lookup(dst)
				if scionTr != nil && header_parsing.IsSCIONMapped(dstIP) {
					if ptb := checkAndGeneratePTB(pkt); ptb != nil {
						device.scionLog.Debugf(scionlog.ComponentEgressLifecycle, "[SCION-EGRESS] IPv6 MTU exceeded, dropping packet and sending PTB len=%d", len(pkt))
						ptbBuf := make([]byte, offset+len(ptb))
						copy(ptbBuf[offset:], ptb)
						if _, err := device.tun.device.Write([][]byte{ptbBuf}, offset); err != nil {
							device.log.Errorf("Failed to write PTB to TUN: %v", err)
						}
						continue
					}
					if peer == nil {
						device.scionLog.Debugf(scionlog.ComponentEgressLifecycle,
							"[SCION-EGRESS] packetId=%d event=peer-lookup-failed lookupDst=%s",
							packetID, dstIP.String())
						device.scionLog.ErrorfEvery(device.scionErrThrottle,
							"peer-lookup-failed/before-translation", scionlog.ComponentEgressLifecycle,
							"[SCION-EGRESS] packetId=%d event=peer-lookup-failed lookupStage=before-translation",
							packetID)
						continue
					}
					device.scionLog.Debugf(scionlog.ComponentEgressLifecycle,
						"[SCION-EGRESS] packetId=%d event=peer-selected-original-dst lookupDst=%s",
						packetID, dstIP.String())

					var mappedFlowID flow.ID
					var mappedProto uint8
					var mappedSnap flow.Snapshot
					var mappedCreated, scionTarget bool
					//Flow Manager with Scion call - mapped
					if device.flowManager != nil {
						if md, err := flow.ParsePacketMetadata(pkt); err == nil {
							var scionSrcIA, scionDstIA addr.IA
							mapped, mapErr := scionTr.MappedDestinationFor(dstIP)
							if mapErr == nil {
								md.SrcIA = mapped.SrcIA.String()
								md.DstIA = mapped.DstIA.String()
								md.SCIONDstIP = mapped.Host
								scionSrcIA = mapped.SrcIA
								scionDstIA = mapped.DstIA
							}
							md.TrafficClass = flow.ClassMappedSCION
							snap, created := device.flowManager.ObserveTx(md, len(pkt), "scion")
							mappedFlowID = snap.ID
							mappedProto = md.Protocol
							mappedSnap, mappedCreated, scionTarget = snap, created, mapErr == nil
							if created {
								device.log.Verbosef(
									"Flow created: id=%d egress=%s class=mapped protocol=%s endpoint_a=%s endpoint_b=%s tx_packets=%d tx_bytes=%d",
									snap.ID, snap.EgressKind, snap.ProtocolName(),
									snap.EndpointA, snap.EndpointB,
									snap.TxPackets, snap.TxBytes,
								)
							}
							if created && snap.TrafficClass == flow.ClassMappedSCION {
								device.scionLog.Debugf(scionlog.ComponentFlow, "[SCION-FLOW] observe flow=%d packetId=%d class=mapped created=true scion=%s -> %s", snap.ID, packetID, scionSrcIA, scionDstIA)
							}
							if mapErr == nil {
								device.rememberSCIONEgress(snap.ID, scionSrcIA, scionDstIA)
							}
							// Register actual SCION wire tuple for reverse lookup
							if mapErr == nil && (md.Protocol == flow.ProtocolTCP || md.Protocol == flow.ProtocolUDP) {
								// Resolve actual src host (translator reachable)
								var srcHostIP net.IP
								if ip4, err := scionTr.WGSrcIPv4(); err == nil {
									srcHostIP = ip4
								} else {
									srcHostIP = net.IP(pkt[IPv6offsetSrc : IPv6offsetSrc+net.IPv6len])
								}
								srcHost := ipToNetipAddr(srcHostIP)
								// Register the host that is actually sent (and that replies
								// carry as source host), not the unmapped host.
								dstHost := mapped.WireHost
								if srcHost.IsValid() && dstHost.IsValid() {
									device.rememberSCIONFlow(snap.ID, md.Protocol, scionSrcIA, scionDstIA, srcHost, dstHost, md.Source.Port, md.Destination.Port)
								}
							}
						} else {
							device.scionLog.Debugf(scionlog.ComponentFlow, "[FLOW] event=parse-failed egress=scion err=%v packetLen=%d ipVersion=6", err, len(pkt))
						}
					}

					var overrideFP string
					if mappedFlowID != 0 {
						device.flowOverrideMu.RLock()
						if device.flowOverrides != nil {
							overrideFP = device.flowOverrides[mappedFlowID]
						}
						device.flowOverrideMu.RUnlock()
					}

					srcIP := net.IP(pkt[IPv6offsetSrc : IPv6offsetSrc+net.IPv6len])
					// SCION endhost/control port. Kept for call-site
					// compatibility; the translator derives the outer UDP
					// source port itself (inner L4 source port for TCP/UDP
					// data flows, DefaultSCIONEndhostPort for SCMP/ICMPv6).
					hostPort := int(header_parsing.DefaultSCIONEndhostPort)
					// A new flow may have to wait for the app's answer; its
					// packets are then held and sent in order once it comes.
					if mappedFlowID != 0 && !device.admitMappedPacket(mappedSnap, mappedCreated,
						scionTarget, pkt, packetID, hostPort) {
						device.scionLog.Debugf(scionlog.ComponentEgressLifecycle,
							"[SCION-EGRESS] packetId=%d flow=%d event=held-for-app",
							packetID, mappedFlowID)
						continue
					}
					start := time.Now()
					newpkt, err := device.translateMappedEgress(scionTr, pkt, dstIP, srcIP, hostPort, mappedFlowID, overrideFP)
					translateDur := time.Since(start)
					if err != nil {
						if errors.Is(err, pathpool.ErrPathPending) {
							mapped, iaErr := scionTr.MappedDestinationFor(dstIP)
							if iaErr != nil {
								device.scionLog.ErrorfEvery(device.scionErrThrottle,
									"translation-failed/ia-extract", scionlog.ComponentEgressLifecycle,
									"[SCION-EGRESS] packetId=%d event=translation-failed reason=ia-extract err=%v",
									packetID, iaErr)
								continue
							}

							pending := device.scionPending()
							if pending == nil {
								device.scionLog.ErrorfEvery(device.scionErrThrottle,
									"translation-failed/pending-nil", scionlog.ComponentEgressLifecycle,
									"[SCION-EGRESS] packetId=%d event=translation-failed reason=pending-nil srcIA=%s dstIA=%s",
									packetID, mapped.SrcIA, mapped.DstIA)
								continue
							}

							pending.Enqueue(mapped.SrcIA, mapped.DstIA, pkt, true, hostPort, packetID)
							device.scionLog.Debugf(scionlog.ComponentEgressLifecycle, "[SCION-EGRESS] packetId=%d event=queued-pending src=%s dst=%s bytes=%d", packetID, mapped.SrcIA, mapped.DstIA, len(pkt))
							continue
						}

						device.scionLog.ErrorfEvery(device.scionErrThrottle,
							"translation-failed/translate", scionlog.ComponentEgressLifecycle,
							"[SCION-EGRESS] packetId=%d event=translation-failed duration=%v err=%v",
							packetID, translateDur, err)
						continue
					}
					elem.PacketID = packetID

					elem.packet = newpkt
					sizes[i] = len(newpkt)
					device.scionLog.Debugf(scionlog.ComponentEgressLifecycle, "[SCION-EGRESS] packetId=%d flow=%d event=outer-built bytes=%d duration=%v", packetID, mappedFlowID, len(newpkt), translateDur)
					if mappedFlowID != 0 && mappedProto == flow.ProtocolICMPv6 {
						if scmpInfo, err := header_parsing.ExtractSCMPInfo(newpkt); err == nil && !scmpInfo.IsError {
							device.rememberSCMPInfo(mappedFlowID, scmpInfo.Family, scmpInfo.SrcIA, scmpInfo.SrcHost, scmpInfo.Identifier, scmpInfo.Sequence)
						}
					}
				} else {
					// Not SCION-mapped - check native SCION outer vs plain
					egressClass2 := flow.TrafficClass(header_parsing.ClassifyEgress(pkt))
					// Checkpoint A for IPv6 native path (non-plain only)
					if egressClass2 != flow.ClassPlainIP {
						var outerSrc, outerDst string
						if len(pkt) >= 40 {
							srcIP := net.IP(pkt[8:24]).String()
							dstIP := net.IP(pkt[24:40]).String()
							srcPort := binary.BigEndian.Uint16(pkt[40:42])
							dstPort := binary.BigEndian.Uint16(pkt[42:44])
							outerSrc = "[" + srcIP + "]:" + strconv.Itoa(int(srcPort))
							outerDst = "[" + dstIP + "]:" + strconv.Itoa(int(dstPort))
						} else {
							outerSrc = "unknown"
							outerDst = "unknown"
						}
						classStr := "unknown"
						switch egressClass2 {
						case flow.ClassNativeSCION:
							classStr = "native"
						case flow.ClassMappedSCION:
							classStr = "mapped"
						}
						device.scionLog.Debugf(scionlog.ComponentEgressLifecycle, "[SCION-EGRESS] class=%s outer=%s->%s len=%d", classStr, outerSrc, outerDst, len(pkt))
					}
					if egressClass2 == flow.ClassNativeSCION {
						peer = device.allowedips.Lookup(dst)
						if device.flowManager != nil {
							if tup, err := header_parsing.ExtractSCIONTuple(pkt); err == nil {
								md := flow.PacketMetadata{
									IPVersion:    6,
									Protocol:     tup.Protocol,
									Source:       flow.Endpoint{Addr: tup.SrcHost, Port: tup.SrcPort},
									Destination:  flow.Endpoint{Addr: tup.DstHost, Port: tup.DstPort},
									SrcIA:        tup.SrcIA.String(),
									DstIA:        tup.DstIA.String(),
									TrafficClass: flow.ClassNativeSCION,
								}
								md = withOuterSocketTuple(md, pkt)
								snap, created := device.flowManager.ObserveTx(md, len(pkt), "scion")
								if created {
									device.log.Verbosef("Flow created: id=%d egress=%s class=native", snap.ID, snap.EgressKind)
								}
								device.scionLog.Debugf(scionlog.ComponentFlow, "[SCION-FLOW] register flow=%d class=native scion=%s,%s:%d -> %s,%s:%d", snap.ID, tup.SrcIA, tup.SrcHost.String(), tup.SrcPort, tup.DstIA, tup.DstHost.String(), tup.DstPort)
								device.rememberSCIONFlow(snap.ID, tup.Protocol, tup.SrcIA, tup.DstIA, tup.SrcHost, tup.DstHost, tup.SrcPort, tup.DstPort)
								device.rememberSCIONEgress(snap.ID, tup.SrcIA, tup.DstIA)
							} else {
								scmpInfo, scmpErr := header_parsing.ExtractSCMPInfo(pkt)
								if scmpErr == nil && !scmpInfo.IsError {
									familyStr := "unknown"
									switch scmpInfo.Family {
									case header_parsing.SCMPFamilyTraceroute:
										familyStr = "traceroute"
									case header_parsing.SCMPFamilyEcho:
										familyStr = "echo"
									}
									typeStr := "request"
									if scmpInfo.Type == slayers.SCMPTypeTracerouteReply || scmpInfo.Type == slayers.SCMPTypeEchoReply {
										typeStr = "reply"
									}
									device.scionLog.Debugf(scionlog.ComponentEgressLifecycle, "[SCION-EGRESS] SCMP parsed family=%s type=%s id=%d seq=%d", familyStr, typeStr, scmpInfo.Identifier, scmpInfo.Sequence)
									md := flow.PacketMetadata{
										IPVersion:    6,
										Protocol:     flow.ProtocolSCMP,
										Source:       flow.Endpoint{Addr: scmpInfo.SrcHost, Port: scmpInfo.Identifier},
										Destination:  flow.Endpoint{Addr: scmpInfo.DstHost, Port: scmpInfo.Identifier},
										SrcIA:        scmpInfo.SrcIA.String(),
										DstIA:        scmpInfo.DstIA.String(),
										TrafficClass: flow.ClassNativeSCION,
									}
									md = withOuterSocketTuple(md, pkt)
									snap, created := device.flowManager.ObserveTx(md, len(pkt), "scion")
									device.scionLog.Debugf(scionlog.ComponentFlow, "[SCION-FLOW] flow=%d class=native egress=scion protocol=SCMP", snap.ID)
									if created {
										device.log.Verbosef("Flow created: id=%d egress=%s class=native SCMP", snap.ID, snap.EgressKind)
									}
									device.rememberSCMPInfo(snap.ID, scmpInfo.Family, scmpInfo.SrcIA, scmpInfo.SrcHost, scmpInfo.Identifier, scmpInfo.Sequence)
									device.scionLog.Debugf(scionlog.ComponentFlow, "[SCION-FLOW] register flow=%d protocol=SCMP family=%s id=%d seq=%d", snap.ID, familyStr, scmpInfo.Identifier, scmpInfo.Sequence)
									device.rememberSCIONEgress(snap.ID, scmpInfo.SrcIA, scmpInfo.DstIA)
								} else {
									if scmpErr != nil {
										device.scionLog.Debugf(scionlog.ComponentEgressLifecycle, "[SCION-EGRESS] SCMP parse-failed err=%v", scmpErr)
									}
									if md, err := flow.ParsePacketMetadata(pkt); err == nil {
										md.TrafficClass = flow.ClassNativeSCION
										snap, _ := device.flowManager.ObserveTx(md, len(pkt), "scion")
										_ = snap
									} else {
										device.scionLog.Debugf(scionlog.ComponentFlow, "[FLOW] event=parse-failed egress=native err=%v", err)
									}
								}
							}
						}
						// For native, peer lookup already done via dst (outer IP) – keep peer for forwarding without translation
						// Skip translation attempt; native packet will be handled as is (no ReadOutboundPacket)
						// Fall through to peer queuing with original pkt (no translation)
					} else {
						peer = device.allowedips.Lookup(dst)
						//Flow manager if Ipv6 and not scion
						if device.flowManager != nil {
							if md, err := flow.ParsePacketMetadata(pkt); err == nil {
								md.TrafficClass = flow.ClassPlainIP
								if snap, created := device.flowManager.ObserveTx(md, len(pkt), "ip"); created {
									device.log.Verbosef(
										"Flow created: id=%d egress=%s protocol=%s endpoint_a=%s endpoint_b=%s tx_packets=%d tx_bytes=%d",
										snap.ID, snap.EgressKind, snap.ProtocolName(),
										snap.EndpointA, snap.EndpointB,
										snap.TxPackets, snap.TxBytes,
									)
								}
							} else {
								device.scionLog.Debugf(scionlog.ComponentFlow, "[FLOW] event=parse-failed egress=ip err=%v packetLen=%d ipVersion=6", err, len(pkt))
							}
						}
					}

				}

			default:
				device.scionLog.Debugf(scionlog.ComponentEgressLifecycle, "[SCION-EGRESS] packetId=%d event=accepted proto=%d", packetID, elem.packet[0]>>4)

				//Flow Manager Kind Unknow if not v6 or v4
				if device.flowManager != nil {
					if md, err := flow.ParsePacketMetadata(pkt); err == nil {
						md.TrafficClass = flow.ClassPlainIP
						if snap, created := device.flowManager.ObserveTx(md, len(pkt), "unknown"); created {
							device.log.Verbosef(
								"Flow created: id=%d egress=%s protocol=%s endpoint_a=%s endpoint_b=%s tx_packets=%d tx_bytes=%d",
								snap.ID, snap.EgressKind, snap.ProtocolName(),
								snap.EndpointA, snap.EndpointB,
								snap.TxPackets, snap.TxBytes,
							)
						}
					} else {
						device.scionLog.Debugf(scionlog.ComponentFlow, "[FLOW] event=parse-failed egress=unknown err=%v packetLen=%d ipVersion=%d", err, len(pkt), pkt[0]>>4)
					}
				}

				continue
			}

			if peer == nil {
				device.scionLog.Debugf(scionlog.ComponentEgressLifecycle, "[SCION-EGRESS] packetId=%d event=peer-lookup-failed", packetID)
				continue
			}
			device.scionLog.Debugf(scionlog.ComponentEgressLifecycle, "[SCION-EGRESS] packetId=%d event=peer-selected", packetID)
			elemsForPeer, ok := elemsByPeer[peer]
			if !ok {
				elemsForPeer = device.GetOutboundElementsContainer()
				elemsByPeer[peer] = elemsForPeer
			}
			elemsForPeer.elems = append(elemsForPeer.elems, elem)
			elems[i] = device.NewOutboundElement()
			bufs[i] = elems[i].buffer[:]
		}

		for peer, elemsForPeer := range elemsByPeer {
			if peer.isRunning.Load() {
				for _, elem := range elemsForPeer.elems {
					if elem.PacketID != 0 {
						device.scionLog.Debugf(scionlog.ComponentEgressLifecycle, "[SCION-EGRESS] packetId=%d event=queued-for-encryption", elem.PacketID)
					}
				}
				peer.StagePackets(elemsForPeer)
				peer.SendStagedPackets()
			} else {
				for _, elem := range elemsForPeer.elems {
					device.PutMessageBuffer(elem.buffer)
					device.PutOutboundElement(elem)
				}
				device.PutOutboundElementsContainer(elemsForPeer)
			}
			delete(elemsByPeer, peer)
		}

		if readErr != nil {
			if errors.Is(readErr, tun.ErrTooManySegments) {
				// TODO: record stat for this
				// This will happen if MSS is surprisingly small (< 576)
				// coincident with reasonably high throughput.
				device.log.Verbosef("Dropped some packets from multi-segment read: %v", readErr)
				continue
			}
			if !device.isClosed() {
				if !errors.Is(readErr, os.ErrClosed) {
					device.log.Errorf("Failed to read packet from TUN device: %v", readErr)
				}
				go device.Close()
			}
			return
		}
	}
}

func (peer *Peer) StagePackets(elems *QueueOutboundElementsContainer) {
	for {
		select {
		case peer.queue.staged <- elems:
			return
		default:
		}
		select {
		case tooOld := <-peer.queue.staged:
			for _, elem := range tooOld.elems {
				peer.device.PutMessageBuffer(elem.buffer)
				peer.device.PutOutboundElement(elem)
			}
			peer.device.PutOutboundElementsContainer(tooOld)
		default:
		}
	}
}

func (peer *Peer) SendStagedPackets() {
top:
	if len(peer.queue.staged) == 0 || !peer.device.isUp() {
		return
	}

	keypair := peer.keypairs.Current()
	if keypair == nil || keypair.sendNonce.Load() >= RejectAfterMessages || time.Since(keypair.created) >= RejectAfterTime {
		peer.SendHandshakeInitiation(false)
		return
	}

	for {
		var elemsContainerOOO *QueueOutboundElementsContainer
		select {
		case elemsContainer := <-peer.queue.staged:
			i := 0
			for _, elem := range elemsContainer.elems {
				elem.peer = peer
				elem.nonce = keypair.sendNonce.Add(1) - 1
				if elem.nonce >= RejectAfterMessages {
					keypair.sendNonce.Store(RejectAfterMessages)
					if elemsContainerOOO == nil {
						elemsContainerOOO = peer.device.GetOutboundElementsContainer()
					}
					elemsContainerOOO.elems = append(elemsContainerOOO.elems, elem)
					continue
				} else {
					elemsContainer.elems[i] = elem
					i++
				}

				elem.keypair = keypair
			}
			elemsContainer.Lock()
			elemsContainer.elems = elemsContainer.elems[:i]

			if elemsContainerOOO != nil {
				peer.StagePackets(elemsContainerOOO) // XXX: Out of order, but we can't front-load go chans
			}

			if len(elemsContainer.elems) == 0 {
				peer.device.PutOutboundElementsContainer(elemsContainer)
				goto top
			}

			// add to parallel and sequential queue
			if peer.isRunning.Load() {
				peer.queue.outbound.c <- elemsContainer
				peer.device.queue.encryption.c <- elemsContainer
			} else {
				for _, elem := range elemsContainer.elems {
					peer.device.PutMessageBuffer(elem.buffer)
					peer.device.PutOutboundElement(elem)
				}
				peer.device.PutOutboundElementsContainer(elemsContainer)
			}

			if elemsContainerOOO != nil {
				goto top
			}
		default:
			return
		}
	}
}

func (peer *Peer) FlushStagedPackets() {
	for {
		select {
		case elemsContainer := <-peer.queue.staged:
			for _, elem := range elemsContainer.elems {
				peer.device.PutMessageBuffer(elem.buffer)
				peer.device.PutOutboundElement(elem)
			}
			peer.device.PutOutboundElementsContainer(elemsContainer)
		default:
			return
		}
	}
}

func calculatePaddingSize(packetSize, mtu int) int {
	lastUnit := packetSize
	if mtu == 0 {
		return ((lastUnit + PaddingMultiple - 1) & ^(PaddingMultiple - 1)) - lastUnit
	}
	if lastUnit > mtu {
		lastUnit %= mtu
	}
	paddedSize := ((lastUnit + PaddingMultiple - 1) & ^(PaddingMultiple - 1))
	if paddedSize > mtu {
		paddedSize = mtu
	}
	return paddedSize - lastUnit
}

/* Encrypts the elements in the queue
 * and marks them for sequential consumption (by releasing the mutex)
 *
 * Obs. One instance per core
 */
func (device *Device) RoutineEncryption(id int) {
	var paddingZeros [PaddingMultiple]byte
	var nonce [chacha20poly1305.NonceSize]byte

	defer device.log.Verbosef("Routine: encryption worker %d - stopped", id)
	device.log.Verbosef("Routine: encryption worker %d - started", id)

	for elemsContainer := range device.queue.encryption.c {
		for _, elem := range elemsContainer.elems {
			// populate header fields
			header := elem.buffer[:MessageTransportHeaderSize]

			fieldType := header[0:4]
			fieldReceiver := header[4:8]
			fieldNonce := header[8:16]

			binary.LittleEndian.PutUint32(fieldType, MessageTransportType)
			binary.LittleEndian.PutUint32(fieldReceiver, elem.keypair.remoteIndex)
			binary.LittleEndian.PutUint64(fieldNonce, elem.nonce)

			// pad content to multiple of 16
			paddingSize := calculatePaddingSize(len(elem.packet), int(device.tun.mtu.Load()))
			elem.packet = append(elem.packet, paddingZeros[:paddingSize]...)

			// encrypt content and release to consumer

			binary.LittleEndian.PutUint64(nonce[4:], elem.nonce)
			elem.packet = elem.keypair.send.Seal(
				header,
				nonce[:],
				elem.packet,
				nil,
			)
		}
		// Log encrypted event for traced packets
		var encFirstID, encLastID uint64
		var encTracedCount int
		for _, elem := range elemsContainer.elems {
			if elem.PacketID != 0 {
				encTracedCount++
				if encFirstID == 0 {
					encFirstID = elem.PacketID
				}
				encLastID = elem.PacketID
			}
		}
		if encFirstID != 0 {
			device.scionLog.Tracef(scionlog.ComponentEgressLifecycle, "[SCION-EGRESS] packetId=%d event=encrypted tracedPackets=%d", encFirstID, encTracedCount)
			if encLastID != encFirstID {
				device.scionLog.Tracef(scionlog.ComponentEgressLifecycle, "[SCION-EGRESS] packetId=%d event=encrypted tracedPackets=%d", encLastID, encTracedCount)
			}
		}
		elemsContainer.Unlock()
	}
}

func (peer *Peer) RoutineSequentialSender(maxBatchSize int) {
	device := peer.device
	defer func() {
		defer device.log.Verbosef("%v - Routine: sequential sender - stopped", peer)
		peer.stopping.Done()
	}()
	device.log.Verbosef("%v - Routine: sequential sender - started", peer)

	bufs := make([][]byte, 0, maxBatchSize)

	for elemsContainer := range peer.queue.outbound.c {
		bufs = bufs[:0]
		if elemsContainer == nil {
			return
		}
		if !peer.isRunning.Load() {
			// peer has been stopped; return re-usable elems to the shared pool.
			// This is an optimization only. It is possible for the peer to be stopped
			// immediately after this check, in which case, elem will get processed.
			// The timers and SendBuffers code are resilient to a few stragglers.
			// TODO: rework peer shutdown order to ensure
			// that we never accidentally keep timers alive longer than necessary.
			elemsContainer.Lock()
			for _, elem := range elemsContainer.elems {
				device.PutMessageBuffer(elem.buffer)
				device.PutOutboundElement(elem)
			}
			device.PutOutboundElementsContainer(elemsContainer)
			continue
		}
		dataSent := false
		elemsContainer.Lock()
		for _, elem := range elemsContainer.elems {
			if len(elem.packet) != MessageKeepaliveSize {
				dataSent = true
			}
			bufs = append(bufs, elem.packet)
		}

		// Log batch with bounded packet IDs for traced packets
		var firstID, lastID uint64
		var tracedCount int
		for _, elem := range elemsContainer.elems {
			if elem.PacketID != 0 {
				tracedCount++
				if firstID == 0 {
					firstID = elem.PacketID
				}
				lastID = elem.PacketID
			}
		}
		if firstID != 0 {
			totalBytes := 0
			for _, b := range bufs {
				totalBytes += len(b)
			}
			device.scionLog.Debugf(scionlog.ComponentEgressLifecycle,
				"[SCION-EGRESS] event=socket-write-start peer=%s firstPacketId=%d lastPacketId=%d tracedPackets=%d buffers=%d totalBytes=%d",
				peer, firstID, lastID, tracedCount, len(bufs), totalBytes)
		}

		peer.timersAnyAuthenticatedPacketTraversal()
		peer.timersAnyAuthenticatedPacketSent()

		err := peer.SendBuffers(bufs)
		if dataSent {
			peer.timersDataSent()
		}
		// Log socket success/failure
		if firstID != 0 {
			if err != nil {
				device.scionLog.ErrorfEvery(device.scionErrThrottle,
					"socket-write-failed", scionlog.ComponentEgressLifecycle,
					"[SCION-EGRESS] event=socket-write-failed peer=%s firstPacketId=%d tracedPackets=%d err=%v",
					peer, firstID, tracedCount, err)
			} else {
				totalBytes := 0
				for _, b := range bufs {
					totalBytes += len(b)
				}
				device.scionLog.Tracef(scionlog.ComponentEgressLifecycle,
					"[SCION-EGRESS] event=socket-write-success peer=%s firstPacketId=%d lastPacketId=%d tracedPackets=%d buffers=%d totalBytes=%d",
					peer, firstID, lastID, tracedCount, len(bufs), totalBytes)
			}
		}
		for _, elem := range elemsContainer.elems {
			device.PutMessageBuffer(elem.buffer)
			device.PutOutboundElement(elem)
		}
		device.PutOutboundElementsContainer(elemsContainer)
		if err != nil {
			var errGSO conn.ErrUDPGSODisabled
			if errors.As(err, &errGSO) {
				device.log.Verbosef(err.Error())
				err = errGSO.RetryErr
			}
		}
		if err != nil {
			device.log.Errorf("%v - Failed to send data packets: %v", peer, err)
			continue
		}

		peer.keepKeyFreshSending()
	}
}
