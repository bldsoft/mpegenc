package ts

import (
	"fmt"

	"github.com/bldsoft/mpegenc/internal/go-astits"

	"github.com/bldsoft/mpegenc/internal/utils"
	"github.com/bldsoft/mpegenc/ts/internal/mux"
)

type packetMetadata struct {
	hasPayload bool
	adaptation *astits.PacketAdaptationField
}

// completedSlot is one input position whose replacement packets are ready.
type completedSlot struct {
	token utils.CommitToken
	// packets is the complete replacement for this input position. It may contain
	// zero packets, one packet, or several packets after repacketization
	packets packetList
}

func newCompletedSlot(token utils.CommitToken, packet *astits.Packet) completedSlot {
	return completedSlot{token: token, packets: packetList{first: packet}}
}

type packetList struct {
	first *astits.Packet
	next  *packetList
}

func (p *packetList) append(packets []*astits.Packet) {
	for p.next != nil {
		p = p.next
	}
	for _, packet := range packets {
		p.next = &packetList{first: packet}
		p = p.next
	}
}

// pendingPESMetadata is the FIFO entry for one source PES.
// TODO Add some limits?
type pendingPESMetadata struct {
	startAdaptation *astits.PacketAdaptationField
	events          []packetMetadata
}

type outputAligner struct {
	packetizer *mux.TSPacketizer

	// pendingPES delays source metadata until the matching regenerated PES starts.
	// e.g. we receive PES B: PUSI=true with PCR
	// meanwhile codec is still processing PES A, so TSPacketizer still produces output PES A
	//
	// if we pass PCR instantly, it will be attached to PES A so we need to buffer it until PESHeader(B)
	pendingPES []pendingPESMetadata

	// ccInitialized prevents later source packets from resetting the regenerated cc
	ccInitialized bool

	// tokens are source slots consumed for this PID but not fully matched to regenerated
	// TS packet yet
	tokens []utils.CommitToken
	// pending keeps the last matched slot uncommitted so delayed packets can still be appended
	// after its token was consumed
	//
	// there was a problem with Flush() where align() have already consumed the token but
	// h264 transformer produced more packets on the flush and we couldnt place them anywhere anymore
	pending  completedSlot
	complete func(completedSlot) error
}

func (a *outputAssembler) newAligner(pid uint16) *outputAligner {
	return &outputAligner{
		packetizer: mux.NewTSPacketizer(pid, &a.pool),
		complete:   a.Commit,
	}
}

// registerInputPacket saves this input packet's TS-level metadata and its place in the output order.
func (a *outputAligner) registerInputPacket(token utils.CommitToken, packet *astits.Packet) error {
	header := packet.Header
	if !a.ccInitialized {
		cc := header.ContinuityCounter
		if !header.HasPayload {
			cc = (cc + 1) & 0x0F
		}
		a.packetizer.SetContinuityCounter(cc)
		a.ccInitialized = true
	}

	var meta packetMetadata
	if astits.HasAdaptationFieldData(packet.AdaptationField) {
		meta.hasPayload = header.HasPayload
		meta.adaptation = astits.CloneAdaptationField(packet.AdaptationField)
	}

	switch {
	case header.HasPayload && header.PayloadUnitStartIndicator:
		// TSPacketizer may still contain the previous PES tail. Applying the new
		// PUSI packet's PCR now could attach it to that tail, so delay it until
		// PESHeader confirms that the regenerated new PES has actually begun
		a.pendingPES = append(a.pendingPES, pendingPESMetadata{startAdaptation: meta.adaptation})
	case meta.adaptation != nil && len(a.pendingPES) > 0:
		// Codec buffering can let more source TS packets arrive before the delayed
		// PES header is emitted. Preserve their metadata in arrival order beside
		// the same pending PES
		pending := &a.pendingPES[len(a.pendingPES)-1]
		pending.events = append(pending.events, meta)
	case meta.adaptation != nil:
		if err := a.writeMetadata(meta); err != nil {
			return err
		}
	}
	a.tokens = append(a.tokens, token)
	return nil
}

func (a *outputAligner) PESHeader(header []byte) error {
	pending := a.pendingPES[0]
	// Schedule PUSI packet metadata before writing header bytes so it lands on the
	// first output TS packet of this PES
	if err := a.packetizer.SetNextPacketAdaptationField(pending.startAdaptation); err != nil {
		return err
	}
	a.pendingPES = utils.DropPrefix(a.pendingPES, 1)

	if err := a.packetizer.BeginPES(header); err != nil {
		return err
	}
	// Replay subsequent source metadata in exact arrival order
	for _, event := range pending.events {
		if err := a.writeMetadata(event); err != nil {
			return err
		}
	}
	return nil
}

func (a *outputAligner) writeMetadata(meta packetMetadata) error {
	if meta.hasPayload {
		return a.packetizer.SetNextPacketAdaptationField(meta.adaptation)
	}
	return a.packetizer.WriteAdaptationOnly(meta.adaptation)
}

func (a *outputAligner) PESPayload(payload []byte) error {
	return a.packetizer.WritePESPayload(payload)
}

func (a *outputAligner) PESEnd() error {
	return a.packetizer.EndPES()
}

// align assigns the packets emitted so far to the oldest pending tokens, one
// packet per token, spilling any surplus onto the last matched token. Tokens
// left without a packet stay pending for a later call.
func (a *outputAligner) align() error {
	packets := a.packetizer.Packets()
	defer a.packetizer.ClearPackets()
	if len(a.tokens) == 0 {
		a.pending.packets.append(packets)
		return nil
	}
	if err := a.completePending(); err != nil {
		return err
	}

	n := min(len(packets), len(a.tokens))
	if n == 0 {
		return nil
	}
	for i := range n - 1 {
		if err := a.complete(newCompletedSlot(a.tokens[i], packets[i])); err != nil {
			return err
		}
	}
	a.pending = newCompletedSlot(a.tokens[n-1], packets[n-1])
	a.pending.packets.append(packets[n:])
	a.tokens = utils.DropPrefix(a.tokens, n)
	return nil
}

func (a *outputAligner) completePending() error {
	if a.pending.packets.first == nil {
		return nil
	}
	if err := a.complete(a.pending); err != nil {
		return err
	}
	a.pending = completedSlot{}
	return nil
}

func (a *outputAligner) flush() error {
	if err := a.packetizer.Flush(); err != nil {
		return err
	}
	if err := a.align(); err != nil {
		return err
	}
	if err := a.completePending(); err != nil {
		return err
	}
	for _, token := range a.tokens {
		if err := a.complete(completedSlot{token: token}); err != nil {
			return err
		}
	}
	a.tokens = a.tokens[:0]
	return nil
}

// outputAssembler owns global output ordering. Every input packet reserves one slot
type outputAssembler struct {
	// queue contains one slot per input TS packet across every PID
	queue utils.CommitQueue[packetList]
	// writer is the final packet sink
	writer *astits.Muxer
	pool   mux.PacketPool
}

func newOutputAssembler(writer *astits.Muxer) *outputAssembler {
	return &outputAssembler{writer: writer}
}

// Reserve records one input TS packet's position.
func (a *outputAssembler) Reserve() utils.CommitToken {
	return a.queue.Reserve()
}

// Commit completes a slot with its final replacement packets.
func (a *outputAssembler) Commit(slot completedSlot) error {
	if err := a.queue.Commit(slot.token, slot.packets); err != nil {
		return fmt.Errorf("assembler: commit token %d: %w", slot.token, err)
	}
	// Committing any token can complete the ready prefix, so attempt a drain
	return a.Drain()
}

// CommitOriginal completes a slot with a detached copy of its source packet. Clones the packet.
func (a *outputAssembler) CommitOriginal(token utils.CommitToken, packet *astits.Packet) error {
	return a.Commit(newCompletedSlot(token, a.copyPacket(packet)))
}

func (a *outputAssembler) copyPacket(src *astits.Packet) *astits.Packet {
	packet := a.pool.Get()
	packet.CopyFrom(src)
	return packet
}

// Drain writes the longest ready prefix of the global queue.
func (a *outputAssembler) Drain() error {
	if a.writer == nil {
		return fmt.Errorf("assembler: nil TS writer")
	}
	return a.queue.Drain(func(packets packetList) error {
		if packets.first == nil {
			return nil
		}
		for p := &packets; p != nil; p = p.next {
			if _, err := a.writer.WritePacket(p.first); err != nil {
				return fmt.Errorf("assembler: write output PID 0x%04X: %w", p.first.Header.PID, err)
			}
		}
		for p := &packets; p != nil; p = p.next {
			a.pool.Release(p.first)
		}
		return nil
	})
}

func (a *outputAssembler) Flush() error {
	if err := a.Drain(); err != nil {
		return err
	}
	if n := a.queue.Len(); n != 0 {
		return fmt.Errorf("assembler: %d output slots remain unresolved", n)
	}
	return nil
}

func (a *outputAssembler) Len() int {
	return a.queue.Len()
}
