package ts

import (
	"bytes"
	"testing"

	"github.com/bldsoft/mpegenc/internal/go-astits"
	"github.com/bldsoft/mpegenc/ts/internal/mux"
)

func testAligner(pid uint16, completed *[]completedSlot) *outputAligner {
	return &outputAligner{
		packetizer: mux.NewTSPacketizer(pid, &mux.PacketPool{}),
		complete: func(slot completedSlot) error {
			*completed = append(*completed, slot)
			return nil
		},
	}
}

func (p packetList) slice() []*astits.Packet {
	var packets []*astits.Packet
	for item := &p; item != nil && item.first != nil; item = item.next {
		packets = append(packets, item.first)
	}
	return packets
}

func TestMediaStreamFlushCompletesPendingSlots(t *testing.T) {
	const pid = 0x100
	var completed []completedSlot
	sink := testAligner(pid, &completed)
	stream := newMediaStream(
		pid,
		astits.StreamTypeH264Video,
		sink,
		&identityMediaTransformer{PESHandler: sink},
	)
	stream.sink.tokens = append(stream.sink.tokens, 0)

	if err := stream.Flush(); err != nil {
		t.Fatal(err)
	}
	if len(completed) != 1 || completed[0].token != 0 || completed[0].packets.first != nil {
		t.Fatalf("completed slots = %+v, want one empty slot for token 0", completed)
	}
}

func TestOutputAlignerStampsPacketsOntoTokensInOrder(t *testing.T) {
	var completed []completedSlot
	a := testAligner(0x100, &completed)
	a.tokens = append(a.tokens, 0)
	if err := a.align(); err != nil {
		t.Fatal(err)
	}
	if len(completed) != 0 {
		t.Fatalf("align with no packets completed %d slots", len(completed))
	}

	a.tokens = append(a.tokens, 1)
	queueOutputAlignerPacket(t, a, 1)
	queueOutputAlignerPacket(t, a, 2)
	if err := a.align(); err != nil {
		t.Fatal(err)
	}
	if err := a.flush(); err != nil {
		t.Fatal(err)
	}

	if len(completed) != 2 {
		t.Fatalf("completed count = %d, want 2", len(completed))
	}
	if completed[0].token != 0 || completed[1].token != 1 {
		t.Fatalf("tokens = %d, %d, want 0, 1", completed[0].token, completed[1].token)
	}
	if completed[0].packets.first.Header.ContinuityCounter != 1 ||
		completed[1].packets.first.Header.ContinuityCounter != 2 {
		t.Fatal("packets not stamped onto their tokens in order")
	}
}

func TestOutputAlignerSpillsSurplusOntoLastToken(t *testing.T) {
	var completed []completedSlot
	a := testAligner(0x100, &completed)
	a.tokens = append(a.tokens, 0)
	queueOutputAlignerPacket(t, a, 1)
	queueOutputAlignerPacket(t, a, 2)
	if err := a.align(); err != nil {
		t.Fatal(err)
	}
	if err := a.flush(); err != nil {
		t.Fatal(err)
	}

	if len(completed) != 1 || completed[0].token != 0 {
		t.Fatalf("completed = %+v, want single slot for token 0", completed)
	}
	packets := completed[0].packets.slice()
	if len(packets) != 2 || packets[0].Header.ContinuityCounter != 1 || packets[1].Header.ContinuityCounter != 2 {
		t.Fatal("surplus packets lost or reordered")
	}
}

func TestOutputAlignerPreservesDelayedSurplusPacket(t *testing.T) {
	var completed []completedSlot
	a := testAligner(0x100, &completed)
	a.tokens = append(a.tokens, 0)
	queueOutputAlignerPacket(t, a, 1)
	queueOutputAlignerPacket(t, a, 2)
	if err := a.align(); err != nil {
		t.Fatal(err)
	}

	queueOutputAlignerPacket(t, a, 3)
	if err := a.flush(); err != nil {
		t.Fatal(err)
	}

	if len(completed) != 1 || completed[0].token != 0 {
		t.Fatalf("completed = %+v, want single slot for token 0", completed)
	}
	packets := completed[0].packets.slice()
	if len(packets) != 3 {
		t.Fatalf("got %d packets with delayed surplus, want 3", len(packets))
	}
	for i, packet := range packets {
		if packet.Header.ContinuityCounter != uint8(i+1) {
			t.Fatal("delayed surplus packet lost or reordered")
		}
	}
}

func TestOutputAlignerFlushCompletesLeftoverTokensEmpty(t *testing.T) {
	var completed []completedSlot
	a := testAligner(0x100, &completed)
	a.tokens = append(a.tokens, 0, 1)
	queueOutputAlignerPacket(t, a, 1)
	if err := a.flush(); err != nil {
		t.Fatal(err)
	}

	if len(completed) != 2 {
		t.Fatalf("completed count = %d, want 2", len(completed))
	}
	if completed[0].token != 0 || len(completed[0].packets.slice()) != 1 {
		t.Fatalf("first token should carry the only packet, got %+v", completed[0])
	}
	if completed[1].token != 1 || completed[1].packets.first != nil {
		t.Fatalf("leftover token should complete with no packets, got %+v", completed[1])
	}
	if len(a.tokens) != 0 {
		t.Fatalf("tokens remain after flush: %d", len(a.tokens))
	}
}

func TestOutputAlignerUsesRegeneratedCCForAdaptationOnlyPacket(t *testing.T) {
	const pid = 0x100
	payloadPacket := func(cc uint8) *astits.Packet {
		return &astits.Packet{Header: astits.PacketHeader{
			ContinuityCounter:         cc,
			HasPayload:                true,
			PayloadUnitStartIndicator: true,
			PID:                       pid,
		}}
	}
	pesHeader := []byte{
		0x00, 0x00, 0x01, 0xE0,
		0x00, 0x00,
		0x80, 0x00, 0x00,
	}

	var completed []completedSlot
	a := testAligner(pid, &completed)
	if err := a.registerInputPacket(0, payloadPacket(4)); err != nil {
		t.Fatal(err)
	}
	if err := a.PESHeader(pesHeader); err != nil {
		t.Fatal(err)
	}
	if err := a.PESPayload(bytes.Repeat([]byte{0x11}, 176)); err != nil {
		t.Fatal(err)
	}
	if err := a.PESEnd(); err != nil {
		t.Fatal(err)
	}

	if err := a.registerInputPacket(1, &astits.Packet{
		Header: astits.PacketHeader{
			ContinuityCounter:  4,
			HasAdaptationField: true,
			PID:                pid,
		},
		AdaptationField: &astits.PacketAdaptationField{
			HasPCR: true,
			PCR:    &astits.ClockReference{Base: 180_000},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.registerInputPacket(2, payloadPacket(5)); err != nil {
		t.Fatal(err)
	}
	if err := a.PESHeader(pesHeader); err != nil {
		t.Fatal(err)
	}
	if err := a.PESPayload([]byte{0x22}); err != nil {
		t.Fatal(err)
	}
	if err := a.PESEnd(); err != nil {
		t.Fatal(err)
	}

	if err := a.flush(); err != nil {
		t.Fatal(err)
	}
	var packets []*astits.Packet
	for _, slot := range completed {
		packets = append(packets, slot.packets.slice()...)
	}
	wantCC := []uint8{4, 5, 5, 6}
	if got, want := len(packets), len(wantCC); got != want {
		t.Fatalf("packet count = %d, want %d", got, want)
	}
	for i, packet := range packets {
		if packet.Header.ContinuityCounter != wantCC[i] {
			t.Fatalf(
				"packet %d continuity counter = %d, want %d",
				i,
				packet.Header.ContinuityCounter,
				wantCC[i],
			)
		}
	}
}

func queueOutputAlignerPacket(t *testing.T, a *outputAligner, cc uint8) {
	t.Helper()
	a.packetizer.SetContinuityCounter((cc + 1) & 0x0F)
	if err := a.packetizer.WriteAdaptationOnly(
		&astits.PacketAdaptationField{DiscontinuityIndicator: true},
	); err != nil {
		t.Fatal(err)
	}
}
