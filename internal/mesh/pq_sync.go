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
)

type pqAckSignal struct {
	complete bool
	missing  []uint16
}

type pqSyncState struct {
	recvPQID           crypto.Key
	recvBuf            []byte
	recvGot            []bool
	recvCount          int
	lastAckSent        time.Time
	remoteHasOurPK     bool
	sendingSessionIdx  uint32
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
	viaRelay := as.viaRelay
	udpConn := e.udpConn
	e.mu.Unlock()
	if sess == nil {
		return
	}
	pkt := sess.Encrypt(frame)
	if isDirect {
		if addr != nil && udpConn != nil {
			_, _ = udpConn.WriteToUDP(pkt, addr)
		}
	} else if !viaRelay.IsZero() {
		e.sendRelayCtrl(viaRelay, sess.RemotePub, pkt)
	}
}

func (e *Engine) installBootstrapSession(sess *crypto.TransportSession, src *net.UDPAddr, viaRelay crypto.Key) {
	isDirect := viaRelay.IsZero()
	as := &activeSession{
		sess:       sess,
		remoteAddr: src,
		viaRelay:   viaRelay,
		isDirect:   isDirect,
		lastUsed:   time.Now(),
	}

	haveRemote := e.pqStore.HasPQID(sess.RemotePQKeyID)

	e.mu.Lock()
	e.sessionsByIdx[sess.LocalIndex] = as
	ps := e.getOrCreatePeerLocked(sess.RemotePub)
	ps.lastSeen = time.Now()
	ps.pqKeyID = sess.RemotePQKeyID
	ps.bootstrapSession = as
	if isDirect && src != nil {
		if !e.isPrivateLANIP(src.IP) {
			ps.wanEndpoint = src.String()
		}
		if ps.controlEndpoint == "" || e.isPrivateLANIP(src.IP) {
			ps.controlEndpoint = src.String()
		}
	} else if !isDirect {
		if ps.relayCandidates == nil {
			ps.relayCandidates = make(map[crypto.Key]relayCandidate)
		}
		if _, ok := ps.relayCandidates[viaRelay]; !ok {
			ps.relayCandidates[viaRelay] = relayCandidate{rttMs: 50, lastSeen: time.Now()}
		}
	}
	if ps.pqSync == nil {
		ps.pqSync = &pqSyncState{}
	}
	if ps.pqSync.sendAckCh == nil {
		ps.pqSync.sendAckCh = make(chan pqAckSignal, 8)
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
		go e.watchPKReceive(sess.RemotePub, sess.RemotePQKeyID, as)
	}
}

func (e *Engine) watchPKReceive(peerPub, wantPQID crypto.Key, as *activeSession) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		<-ticker.C
		if e.pqStore.HasPQID(wantPQID) {
			return
		}
		e.mu.Lock()
		ps := e.peers[peerPub]
		if ps == nil || ps.bootstrapSession != as {
			e.mu.Unlock()
			return
		}
		var missing []uint16
		recvCount := 0
		if ps.pqSync != nil && ps.pqSync.recvPQID == wantPQID && len(ps.pqSync.recvGot) == pqTotalChunks {
			recvCount = ps.pqSync.recvCount
			for i := 0; i < pqTotalChunks && len(missing) < 64; i++ {
				if !ps.pqSync.recvGot[i] {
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
	fromPub := as.sess.RemotePub
	haveRemote := e.pqStore.HasPQID(remotePQID)

	startSender := false
	var ackCh chan pqAckSignal

	e.mu.Lock()
	ps := e.getOrCreatePeerLocked(fromPub)
	ps.pqKeyID = remotePQID
	if ps.pqSync == nil {
		ps.pqSync = &pqSyncState{sendAckCh: make(chan pqAckSignal, 8)}
	}
	if ps.pqSync.sendAckCh == nil {
		ps.pqSync.sendAckCh = make(chan pqAckSignal, 8)
	}
	if flags&pqFlagHavePK != 0 {
		ps.pqSync.remoteHasOurPK = true
	}
	if flags&pqFlagNeedPK != 0 && wantID == e.pqID.PQKeyID {
		if ps.pqSync.sendingSessionIdx != as.sess.LocalIndex {
			ps.pqSync.sendingSessionIdx = as.sess.LocalIndex
			ackCh = ps.pqSync.sendAckCh
			startSender = true
		}
	}
	e.mu.Unlock()

	if startSender {
		go e.runPKSender(fromPub, as, ackCh)
	}
	if haveRemote {
		// Let peer know we already have their verified PK cached.
		e.sendOnSession(as, encodePQPubKeyReq(pqFlagHavePK, e.pqID.PQKeyID, remotePQID))
	}
	e.maybeUpgradePeerToPQFull(fromPub, as)
}

func (e *Engine) runPKSender(peerPub crypto.Key, as *activeSession, ackCh chan pqAckSignal) {
	defer func() {
		e.mu.Lock()
		if ps := e.peers[peerPub]; ps != nil && ps.pqSync != nil && ps.pqSync.sendingSessionIdx == as.sess.LocalIndex {
			ps.pqSync.sendingSessionIdx = 0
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
				time.Sleep(2 * time.Millisecond)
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
				if ps := e.peers[peerPub]; ps != nil && ps.pqSync != nil {
					ps.pqSync.remoteHasOurPK = true
				}
				e.mu.Unlock()
				e.maybeUpgradePeerToPQFull(peerPub, as)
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
			// Check if peer already upgraded or bootstrap session replaced
			e.mu.Lock()
			ps := e.peers[peerPub]
			done := ps == nil || ps.bootstrapSession != as || (ps.pqSync != nil && ps.pqSync.remoteHasOurPK)
			e.mu.Unlock()
			if done {
				return
			}
			// Re-send last chunk to trigger a fresh selective ACK from receiver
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
		e.maybeUpgradePeerToPQFull(fromPub, as)
		return
	}

	var completedBuf []byte
	var sendNack bool
	var missing []uint16

	e.mu.Lock()
	ps := e.getOrCreatePeerLocked(fromPub)
	if ps.pqSync == nil {
		ps.pqSync = &pqSyncState{sendAckCh: make(chan pqAckSignal, 8)}
	}
	st := ps.pqSync
	if st.recvPQID != senderPQID || len(st.recvBuf) != crypto.PQMcEliecePKSize {
		st.recvPQID = senderPQID
		st.recvBuf = make([]byte, crypto.PQMcEliecePKSize)
		st.recvGot = make([]bool, pqTotalChunks)
		st.recvCount = 0
	}
	if !st.recvGot[chunkIdx] {
		copy(st.recvBuf[offset:offset+len(chunk)], chunk)
		st.recvGot[chunkIdx] = true
		st.recvCount++
	}
	if st.recvCount == pqTotalChunks {
		completedBuf = st.recvBuf
		st.recvBuf = nil
		st.recvGot = nil
		st.recvCount = 0
	} else if chunkIdx == pqTotalChunks-1 || (st.recvCount%32 == 0 && time.Since(st.lastAckSent) > 60*time.Millisecond) {
		st.lastAckSent = time.Now()
		sendNack = true
		for i := 0; i < pqTotalChunks && len(missing) < 64; i++ {
			if !st.recvGot[i] {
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
		e.maybeUpgradePeerToPQFull(fromPub, as)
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

	fromPub := as.sess.RemotePub
	var ch chan pqAckSignal
	e.mu.Lock()
	if ps := e.peers[fromPub]; ps != nil && ps.pqSync != nil {
		if complete {
			ps.pqSync.remoteHasOurPK = true
		}
		ch = ps.pqSync.sendAckCh
	}
	e.mu.Unlock()

	if ch != nil {
		select {
		case ch <- pqAckSignal{complete: complete, missing: missing}:
		default:
		}
	}
	if complete {
		e.maybeUpgradePeerToPQFull(fromPub, as)
	}
}

// maybeUpgradePeerToPQFull transitions a peer from Phase 0 Bootstrap to Phase 1 1-RTT Full PQ
// once both peers have verified & cached each other's 261 KB Classic McEliece public keys.
func (e *Engine) maybeUpgradePeerToPQFull(peerPub crypto.Key, bootAS *activeSession) {
	cached, ok := e.pqStore.GetByWGPub(peerPub)
	if !ok {
		return
	}
	now := time.Now()
	e.mu.Lock()
	ps := e.peers[peerPub]
	if ps == nil {
		e.mu.Unlock()
		return
	}
	if ps.pqSync == nil {
		ps.pqSync = &pqSyncState{}
	}
	remoteReady := ps.pqSync.remoteHasOurPK
	// Check if already upgraded to a fresh full PQ session on this path
	if bootAS != nil && bootAS.isDirect && ps.directSession != nil && ps.directSession.sess.IsPQFull &&
		time.Since(ps.directSession.sess.CreatedAt) < 10*time.Second {
		e.mu.Unlock()
		return
	}
	if bootAS != nil && !bootAS.isDirect && ps.relayedSession != nil && ps.relayedSession.sess.IsPQFull &&
		time.Since(ps.relayedSession.sess.CreatedAt) < 10*time.Second {
		e.mu.Unlock()
		return
	}
	if !remoteReady {
		e.mu.Unlock()
		return
	}
	if !ps.pqSync.lastUpgradeAttempt.IsZero() && now.Sub(ps.pqSync.lastUpgradeAttempt) < 300*time.Millisecond {
		e.mu.Unlock()
		return
	}
	weAreLeader := bytes.Compare(e.pqID.PQKeyID[:], cached.PQKeyID[:]) < 0
	var targetAddr *net.UDPAddr
	var viaRelay crypto.Key
	if bootAS != nil {
		targetAddr = bootAS.remoteAddr
		viaRelay = bootAS.viaRelay
	} else if ps.controlEndpoint != "" {
		targetAddr, _ = net.ResolveUDPAddr("udp4", ps.controlEndpoint)
	}
	if weAreLeader {
		ps.pqSync.lastUpgradeAttempt = now
	}
	e.mu.Unlock()

	if weAreLeader {
		e.initiatePQHandshake(cached, targetAddr, viaRelay)
		return
	}
	// Non-leader schedules a brief fallback in case leader's PacketPQInit was lost over UDP.
	go func() {
		time.Sleep(350 * time.Millisecond)
		e.mu.Lock()
		ps2 := e.peers[peerPub]
		if ps2 == nil {
			e.mu.Unlock()
			return
		}
		if bootAS != nil && bootAS.isDirect && ps2.directSession != nil && ps2.directSession.sess.IsPQFull {
			e.mu.Unlock()
			return
		}
		if bootAS != nil && !bootAS.isDirect && ps2.relayedSession != nil && ps2.relayedSession.sess.IsPQFull {
			e.mu.Unlock()
			return
		}
		if ps2.pqSync != nil && time.Since(ps2.pqSync.lastUpgradeAttempt) < 500*time.Millisecond {
			e.mu.Unlock()
			return
		}
		if ps2.pqSync != nil {
			ps2.pqSync.lastUpgradeAttempt = time.Now()
		}
		e.mu.Unlock()
		e.initiatePQHandshake(cached, targetAddr, viaRelay)
	}()
}
