package mesh

import (
	"bytes"
	"encoding/binary"
	"log"
	"net"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

const (
	// 1100B chunk -> 238 chunks for 261,120B Classic McEliece-348864f PK.
	// Outer encrypted packet size: 1100 + 41 (frame hdr) + 29 (transport hdr+tag) = 1170 B direct,
	// and 1170 + 62 = 1232 B even when relayed (fits inside IPv6 minimum 1280 MTU!).
	pqChunkSize   = 1100
	pqTotalChunks = (crypto.PQMcEliecePKSize + pqChunkSize - 1) / pqChunkSize

	pqFlagNeedPK byte = 1 << 0
	pqFlagHavePK byte = 1 << 1

	// Resource bounds on isolated Phase 0 bootstrap state to prevent 261KB/session OOM DoS.
	maxBootSessions          = 32
	maxConcurrentPKTransfers = 8
	bootSessionIdleTimeout   = 30 * time.Second
)

type pqAckSignal struct {
	complete bool
	missing  []uint16
}

// bootstrapPeerState holds ALL Phase 0 PK-sync state completely isolated from Engine.peers!
// Phase 0 NEVER mutates Engine.peers[claimedWGPub] (pqKeyID, endpoints, wgPairPSK, etc.).
type bootstrapPeerState struct {
	as                 *activeSession
	remoteWGPub        crypto.Key
	remotePQID         crypto.Key
	recvPQID           crypto.Key
	recvBuf            []byte
	recvGot            []bool
	recvCount          int
	lastActivity       time.Time
	lastAckSent        time.Time
	remoteHasOurPK     bool
	sending            bool
	sendAckCh          chan pqAckSignal
	lastUpgradeAttempt time.Time
}

func encodePQPubKeyReq(flags byte, localPQID, wantRemotePQID crypto.Key) []byte {
	out := make([]byte, 0, 1+1+crypto.KeySize+crypto.KeySize)
	out = append(out, FramePQPubKeyReq, flags)
	out = append(out, localPQID[:]...)
	out = append(out, wantRemotePQID[:]...)
	return out
}

func encodePQPubKeyChunk(senderPQID crypto.Key, chunkIdx int, fullPK []byte) []byte {
	off := chunkIdx * pqChunkSize
	end := off + pqChunkSize
	if end > len(fullPK) {
		end = len(fullPK)
	}
	chunk := fullPK[off:end]
	out := make([]byte, 0, 1+crypto.KeySize+4+4+len(chunk))
	out = append(out, FramePQPubKeyChunk)
	out = append(out, senderPQID[:]...)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(fullPK)))
	out = binary.LittleEndian.AppendUint32(out, uint32(off))
	out = append(out, chunk...)
	return out
}

func encodePQPubKeyAck(senderPQID crypto.Key, complete bool, missing []uint16) []byte {
	if len(missing) > 64 {
		missing = missing[:64]
	}
	out := make([]byte, 0, 1+crypto.KeySize+1+2+len(missing)*2)
	out = append(out, FramePQPubKeyAck)
	out = append(out, senderPQID[:]...)
	if complete {
		out = append(out, 1)
	} else {
		out = append(out, 0)
	}
	out = binary.LittleEndian.AppendUint16(out, uint16(len(missing)))
	for _, idx := range missing {
		out = binary.LittleEndian.AppendUint16(out, idx)
	}
	return out
}

func (e *Engine) sendOnSession(as *activeSession, frame []byte) {
	if as == nil {
		return
	}
	e.mu.Lock()
	sess := as.sess
	isDirect := as.isDirect
	addr := as.remoteAddr
	tlsChan := as.tlsChannelID
	viaRelay := as.viaRelay
	e.mu.Unlock()
	if sess == nil {
		return
	}
	pkt := sess.Encrypt(frame)
	if len(pkt) == 0 {
		return
	}
	if isDirect {
		e.sendDirectCtrl(addr, tlsChan, pkt)
	} else if !viaRelay.IsZero() {
		e.sendRelayCtrl(viaRelay, sess.RemotePub, pkt)
	}
}

// installBootstrapSession stores the Phase 0 session STRICTLY inside e.bootSessions (and e.sessionsByIdx),
// NEVER touching e.peers[claimedWGPub], ps.pqKeyID, endpoints, or wgPairPSK!
func (e *Engine) installBootstrapSession(sess *crypto.TransportSession, src *net.UDPAddr, viaRelay crypto.Key) {
	e.installBootstrapSessionOn(sess, src, "", viaRelay)
}

func (e *Engine) installBootstrapSessionOn(sess *crypto.TransportSession, src *net.UDPAddr, tlsChanID string, viaRelay crypto.Key) {
	isDirect := viaRelay.IsZero()
	now := time.Now()
	as := &activeSession{
		sess:         sess,
		remoteAddr:   src,
		tlsChannelID: tlsChanID,
		viaRelay:     viaRelay,
		isDirect:     isDirect,
		lastUsed:     now,
	}

	haveRemote := e.pqStore.HasPQID(sess.RemotePQKeyID)

	e.mu.Lock()
	// Enforce bounded isolated bootSessions table (evict expired or oldest entry if at cap)
	if len(e.bootSessions) >= maxBootSessions {
		var oldestIdx uint32
		var oldestTime time.Time
		for idx, bs := range e.bootSessions {
			if now.Sub(bs.lastActivity) > bootSessionIdleTimeout {
				e.deleteBootSessionLocked(idx)
				continue
			}
			if oldestTime.IsZero() || bs.lastActivity.Before(oldestTime) {
				oldestTime = bs.lastActivity
				oldestIdx = idx
			}
		}
		if len(e.bootSessions) >= maxBootSessions && oldestIdx != 0 {
			e.deleteBootSessionLocked(oldestIdx)
		}
	}
	e.sessionsByIdx[sess.LocalIndex] = as
	e.bootSessions[sess.LocalIndex] = &bootstrapPeerState{
		as:           as,
		remoteWGPub:  sess.RemotePub,
		remotePQID:   sess.RemotePQKeyID,
		lastActivity: now,
		sendAckCh:    make(chan pqAckSignal, 8),
	}
	e.mu.Unlock()

	e.pqBootstraps.Add(1)

	flags := byte(0)
	if haveRemote {
		flags |= pqFlagHavePK
	} else {
		flags |= pqFlagNeedPK
	}
	req := encodePQPubKeyReq(flags, e.pqID.PQKeyID, sess.RemotePQKeyID)
	e.sendOnSession(as, req)

	if !haveRemote {
		go e.watchPKReceive(sess.LocalIndex, sess.RemotePQKeyID, as)
	}
}

func (e *Engine) deleteBootSessionLocked(localIdx uint32) {
	if bs, ok := e.bootSessions[localIdx]; ok {
		if bs.recvBuf != nil {
			crypto.ZeroBytes(bs.recvBuf)
			bs.recvBuf = nil
		}
		bs.recvGot = nil
		delete(e.bootSessions, localIdx)
	}
	if as, ok := e.sessionsByIdx[localIdx]; ok && as.sess != nil && as.sess.IsBootstrap {
		delete(e.sessionsByIdx, localIdx)
	}
}

func (e *Engine) activePKTransferCountLocked() int {
	cnt := 0
	for _, bs := range e.bootSessions {
		if bs.recvBuf != nil {
			cnt++
		}
	}
	return cnt
}

func (e *Engine) watchPKReceive(bootIdx uint32, wantPQID crypto.Key, as *activeSession) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		<-ticker.C
		if e.pqStore.HasPQID(wantPQID) {
			return
		}
		e.mu.Lock()
		bs := e.bootSessions[bootIdx]
		if bs == nil || bs.as != as {
			e.mu.Unlock()
			return
		}
		var missing []uint16
		recvCount := 0
		if bs.recvPQID == wantPQID && len(bs.recvGot) == pqTotalChunks {
			recvCount = bs.recvCount
			for i := 0; i < pqTotalChunks && len(missing) < 64; i++ {
				if !bs.recvGot[i] {
					missing = append(missing, uint16(i))
				}
			}
		}
		e.mu.Unlock()

		if recvCount == 0 {
			req := encodePQPubKeyReq(pqFlagNeedPK, e.pqID.PQKeyID, wantPQID)
			e.sendOnSession(as, req)
		} else if len(missing) > 0 {
			ack := encodePQPubKeyAck(wantPQID, false, missing)
			e.sendOnSession(as, ack)
		}
	}
}

func (e *Engine) handlePQPubKeyReq(as *activeSession, frame []byte) {
	if len(frame) < 1+1+crypto.KeySize+crypto.KeySize {
		return
	}
	flags := frame[1]
	var remotePQID, wantID crypto.Key
	copy(remotePQID[:], frame[2:2+crypto.KeySize])
	copy(wantID[:], frame[2+crypto.KeySize:2+2*crypto.KeySize])
	if remotePQID != as.sess.RemotePQKeyID {
		return
	}
	haveRemote := e.pqStore.HasPQID(remotePQID)

	startSender := false
	isTLS := false
	var ackCh chan pqAckSignal

	e.mu.Lock()
	bs := e.bootSessions[as.sess.LocalIndex]
	if bs == nil || bs.as != as {
		e.mu.Unlock()
		return
	}
	bs.lastActivity = time.Now()
	if flags&pqFlagHavePK != 0 {
		bs.remoteHasOurPK = true
	}
	if flags&pqFlagNeedPK != 0 && wantID == e.pqID.PQKeyID && !bs.sending {
		bs.sending = true
		ackCh = bs.sendAckCh
		isTLS = as.tlsChannelID != ""
		startSender = true
	}
	e.mu.Unlock()

	if startSender {
		go e.runPKSender(as.sess.LocalIndex, as, ackCh, isTLS)
	}
	if haveRemote {
		// Let peer know we already have their verified PK cached.
		e.sendOnSession(as, encodePQPubKeyReq(pqFlagHavePK, e.pqID.PQKeyID, remotePQID))
	}
	e.maybeUpgradeBootToPQFull(as.sess.LocalIndex)
}

func (e *Engine) runPKSender(bootIdx uint32, as *activeSession, ackCh chan pqAckSignal, isTLS bool) {
	defer func() {
		e.mu.Lock()
		if bs := e.bootSessions[bootIdx]; bs != nil && bs.as == as {
			bs.sending = false
		}
		e.mu.Unlock()
	}()

	pkBytes := e.pqID.PKBytes
	sendList := func(indices []int) {
		for n, idx := range indices {
			if idx < 0 || idx >= pqTotalChunks {
				continue
			}
			frame := encodePQPubKeyChunk(e.pqID.PQKeyID, idx, pkBytes)
			e.sendOnSession(as, frame)
			if (n+1)%16 == 0 {
				if isTLS {
					time.Sleep(4 * time.Millisecond)
				} else {
					time.Sleep(2 * time.Millisecond)
				}
			}
		}
	}

	// Initial burst: all 238 chunks (~30ms paced)
	all := make([]int, pqTotalChunks)
	for i := range all {
		all[i] = i
	}
	sendList(all)

	timer := time.NewTimer(220 * time.Millisecond)
	defer timer.Stop()

	for attempt := 0; attempt < 25; attempt++ {
		select {
		case sig := <-ackCh:
			if sig.complete {
				e.mu.Lock()
				if bs := e.bootSessions[bootIdx]; bs != nil {
					bs.remoteHasOurPK = true
					bs.lastActivity = time.Now()
				}
				e.mu.Unlock()
				e.maybeUpgradeBootToPQFull(bootIdx)
				return
			}
			if len(sig.missing) > 0 {
				idxs := make([]int, len(sig.missing))
				for i, m := range sig.missing {
					idxs[i] = int(m)
				}
				sendList(idxs)
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(220 * time.Millisecond)

		case <-timer.C:
			e.mu.Lock()
			bs := e.bootSessions[bootIdx]
			done := bs == nil || bs.as != as || bs.remoteHasOurPK
			e.mu.Unlock()
			if done {
				return
			}
			// Re-send first & last chunk to trigger a fresh selective ACK from receiver
			sendList([]int{0, pqTotalChunks - 1})
			timer.Reset(250 * time.Millisecond)
		}
	}
}

func (e *Engine) handlePQPubKeyChunk(as *activeSession, frame []byte) {
	const hdrLen = 1 + crypto.KeySize + 4 + 4
	if len(frame) <= hdrLen {
		return
	}
	var senderPQID crypto.Key
	copy(senderPQID[:], frame[1:1+crypto.KeySize])
	if senderPQID != as.sess.RemotePQKeyID {
		return
	}
	totalLen := int(binary.LittleEndian.Uint32(frame[1+crypto.KeySize : 1+crypto.KeySize+4]))
	offset := int(binary.LittleEndian.Uint32(frame[1+crypto.KeySize+4 : hdrLen]))
	chunk := frame[hdrLen:]

	if totalLen != crypto.PQMcEliecePKSize || offset < 0 || offset%pqChunkSize != 0 || offset+len(chunk) > totalLen {
		return
	}
	chunkIdx := offset / pqChunkSize
	if chunkIdx >= pqTotalChunks {
		return
	}
	expectedChunkLen := pqChunkSize
	if offset+expectedChunkLen > totalLen {
		expectedChunkLen = totalLen - offset
	}
	if len(chunk) != expectedChunkLen {
		return
	}

	fromPub := as.sess.RemotePub
	if e.pqStore.HasPQID(senderPQID) {
		e.sendOnSession(as, encodePQPubKeyAck(senderPQID, true, nil))
		e.maybeUpgradeBootToPQFull(as.sess.LocalIndex)
		return
	}

	// If this WGPub is already bound to a mesh IP in our immutable registry, enforce any --peer-pq-key IP pin
	// BEFORE even allocating a 261 KB receive buffer!
	if b, ok := e.reg.GetByPubKey(fromPub.Base64()); ok {
		if err := e.pqStore.CheckIPPin(b.IP, senderPQID); err != nil {
			log.Printf("[pq] REJECTED Phase 0 PK chunk from peer=%s ip=%s pq_id=%s: %v",
				fromPub.Short(), b.IP, senderPQID.Short(), err)
			e.droppedInvalidMAC.Add(1)
			return
		}
	}

	var completedBuf []byte
	var sendNack bool
	var missing []uint16

	e.mu.Lock()
	bs := e.bootSessions[as.sess.LocalIndex]
	if bs == nil || bs.as != as {
		e.mu.Unlock()
		return
	}
	bs.lastActivity = time.Now()
	if bs.recvPQID != senderPQID || len(bs.recvBuf) != crypto.PQMcEliecePKSize {
		// Enforce strict concurrent 261 KB buffer cap to prevent memory exhaustion OOM.
		if bs.recvBuf == nil && e.activePKTransferCountLocked() >= maxConcurrentPKTransfers {
			e.mu.Unlock()
			return
		}
		bs.recvPQID = senderPQID
		bs.recvBuf = make([]byte, crypto.PQMcEliecePKSize)
		bs.recvGot = make([]bool, pqTotalChunks)
		bs.recvCount = 0
	}
	if !bs.recvGot[chunkIdx] {
		copy(bs.recvBuf[offset:offset+len(chunk)], chunk)
		bs.recvGot[chunkIdx] = true
		bs.recvCount++
	}
	if bs.recvCount == pqTotalChunks {
		completedBuf = bs.recvBuf
		bs.recvBuf = nil
		bs.recvGot = nil
		bs.recvCount = 0
	} else if chunkIdx == pqTotalChunks-1 || (bs.recvCount%32 == 0 && time.Since(bs.lastAckSent) > 60*time.Millisecond) {
		bs.lastAckSent = time.Now()
		sendNack = true
		for i := 0; i < pqTotalChunks && len(missing) < 64; i++ {
			if !bs.recvGot[i] {
				missing = append(missing, uint16(i))
			}
		}
	}
	e.mu.Unlock()

	if sendNack && len(missing) > 0 {
		e.sendOnSession(as, encodePQPubKeyAck(senderPQID, false, missing))
	}

	if completedBuf != nil {
		// Strictly verify 32-byte SHA-512 commitment & any pinned PQKeyID before persisting!
		if _, err := e.pqStore.Put(senderPQID, fromPub, completedBuf); err != nil {
			log.Printf("[pq] REJECTED Classic McEliece PK from peer=%s pq_id=%s: %v",
				fromPub.Short(), senderPQID.Short(), err)
			e.droppedInvalidMAC.Add(1)
			return
		}
		log.Printf("[pq] verified & cached %dB Classic McEliece PK for peer=%s pq_id=%s",
			len(completedBuf), fromPub.Short(), senderPQID.Short())

		ack := encodePQPubKeyAck(senderPQID, true, nil)
		e.sendOnSession(as, ack)
		e.sendOnSession(as, encodePQPubKeyReq(pqFlagHavePK, e.pqID.PQKeyID, senderPQID))
		e.maybeUpgradeBootToPQFull(as.sess.LocalIndex)
	}
}

func (e *Engine) handlePQPubKeyAck(as *activeSession, frame []byte) {
	const hdrLen = 1 + crypto.KeySize + 1 + 2
	if len(frame) < hdrLen {
		return
	}
	var senderPQID crypto.Key
	copy(senderPQID[:], frame[1:1+crypto.KeySize])
	if senderPQID != e.pqID.PQKeyID {
		return
	}
	complete := frame[1+crypto.KeySize] != 0
	missCount := int(binary.LittleEndian.Uint16(frame[1+crypto.KeySize+1 : hdrLen]))
	if hdrLen+missCount*2 > len(frame) {
		return
	}
	var missing []uint16
	if !complete && missCount > 0 {
		missing = make([]uint16, missCount)
		for i := 0; i < missCount; i++ {
			missing[i] = binary.LittleEndian.Uint16(frame[hdrLen+i*2 : hdrLen+(i+1)*2])
		}
	}

	var ch chan pqAckSignal
	e.mu.Lock()
	if bs := e.bootSessions[as.sess.LocalIndex]; bs != nil && bs.as == as {
		bs.lastActivity = time.Now()
		if complete {
			bs.remoteHasOurPK = true
		}
		ch = bs.sendAckCh
	}
	e.mu.Unlock()

	if ch != nil {
		select {
		case ch <- pqAckSignal{complete: complete, missing: missing}:
		default:
		}
	}
	if complete {
		e.maybeUpgradeBootToPQFull(as.sess.LocalIndex)
	}
}

// maybeUpgradeBootToPQFull transitions an isolated Phase 0 bootstrap session to Phase 1 1-RTT Full PQ
// once both peers have verified & cached each other's 261 KB Classic McEliece public keys.
func (e *Engine) maybeUpgradeBootToPQFull(bootIdx uint32) {
	now := time.Now()
	e.mu.Lock()
	bs := e.bootSessions[bootIdx]
	if bs == nil || bs.as == nil {
		e.mu.Unlock()
		return
	}
	remotePQID := bs.remotePQID
	remotePub := bs.remoteWGPub
	remoteReady := bs.remoteHasOurPK
	bootAS := bs.as
	if !remoteReady {
		e.mu.Unlock()
		return
	}
	// Check if peer already upgraded to a fresh full PQ session on this path
	if ps := e.peers[remotePub]; ps != nil {
		if bootAS.isDirect && ps.directSession != nil && ps.directSession.sess.IsPQFull &&
			time.Since(ps.directSession.sess.CreatedAt) < 10*time.Second {
			e.mu.Unlock()
			return
		}
		if !bootAS.isDirect && ps.relayedSession != nil && ps.relayedSession.sess.IsPQFull &&
			time.Since(ps.relayedSession.sess.CreatedAt) < 10*time.Second {
			e.mu.Unlock()
			return
		}
	}
	if !bs.lastUpgradeAttempt.IsZero() && now.Sub(bs.lastUpgradeAttempt) < 300*time.Millisecond {
		e.mu.Unlock()
		return
	}
	targetAddr := bootAS.remoteAddr
	targetTLS := bootAS.tlsChannelID
	viaRelay := bootAS.viaRelay
	e.mu.Unlock()

	cached, ok := e.pqStore.GetByPQID(remotePQID)
	if !ok || cached.WGPub != remotePub {
		return
	}
	weAreLeader := bytes.Compare(e.pqID.PQKeyID[:], cached.PQKeyID[:]) < 0
	if weAreLeader {
		e.mu.Lock()
		if bs2 := e.bootSessions[bootIdx]; bs2 != nil {
			bs2.lastUpgradeAttempt = now
		}
		e.mu.Unlock()
		e.initiatePQHandshakeOn(cached, targetAddr, targetTLS, viaRelay)
		return
	}
	// Non-leader schedules a brief fallback in case leader's PacketPQInit was lost over UDP.
	go func() {
		time.Sleep(350 * time.Millisecond)
		e.mu.Lock()
		bs2 := e.bootSessions[bootIdx]
		if bs2 == nil || bs2.as != bootAS {
			e.mu.Unlock()
			return
		}
		if ps2 := e.peers[remotePub]; ps2 != nil {
			if bootAS.isDirect && ps2.directSession != nil && ps2.directSession.sess.IsPQFull {
				e.mu.Unlock()
				return
			}
			if !bootAS.isDirect && ps2.relayedSession != nil && ps2.relayedSession.sess.IsPQFull {
				e.mu.Unlock()
				return
			}
		}
		if time.Since(bs2.lastUpgradeAttempt) < 500*time.Millisecond {
			e.mu.Unlock()
			return
		}
		bs2.lastUpgradeAttempt = time.Now()
		e.mu.Unlock()
		e.initiatePQHandshakeOn(cached, targetAddr, targetTLS, viaRelay)
	}()
}
