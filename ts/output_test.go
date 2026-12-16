package ts

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/bldsoft/mpegenc/internal/go-astits"
	"github.com/bldsoft/mpegenc/ts/internal/mux"
)

func TestOutputAssemblerBlocksReadyLaterSlotUntilEarlierCommits(t *testing.T) {
	var output bytes.Buffer
	assembler := newOutputAssembler(astits.NewMuxer(context.Background(), &output))

	earlier := assembler.Reserve()
	later := assembler.Reserve()

	packet := testAssemblerPacket(0x101, 2, nil, []byte{0xA2})
	if err := assembler.CommitOriginal(later, packet); err != nil {
		t.Fatal(err)
	}
	if output.Len() != 0 {
		t.Fatalf("wrote %d bytes while earlier slot is pending", output.Len())
	}

	packet.Header.PID = 0x100
	packet.Payload[0] = 0xA1
	if err := assembler.CommitOriginal(earlier, packet); err != nil {
		t.Fatal(err)
	}

	packets := demuxAssemblerPackets(t, output.Bytes())
	if got, want := len(packets), 2; got != want {
		t.Fatalf("packet count = %d, want %d", got, want)
	}
	if packets[0].Header.PID != 0x100 || len(packets[0].Payload) == 0 || packets[0].Payload[0] != 0xA1 {
		t.Fatalf("first drained packet = PID 0x%04X payload %v", packets[0].Header.PID, packets[0].Payload)
	}
	if packets[1].Header.PID != 0x101 || len(packets[1].Payload) == 0 || packets[1].Payload[0] != 0xA2 {
		t.Fatalf("second drained packet = PID 0x%04X payload %v", packets[1].Header.PID, packets[1].Payload)
	}
}

func TestOutputAssemblerEmptyCommitUnblocksLaterSlotsWithoutWriting(t *testing.T) {
	var output bytes.Buffer
	assembler := newOutputAssembler(astits.NewMuxer(context.Background(), &output))

	empty := assembler.Reserve()
	later := assembler.Reserve()

	packet := testAssemblerPacket(0x101, 2, nil, []byte{0xB2})
	if err := assembler.Commit(newCompletedSlot(later, packet)); err != nil {
		t.Fatal(err)
	}
	if err := assembler.Commit(completedSlot{token: empty}); err != nil {
		t.Fatal(err)
	}

	packets := demuxAssemblerPackets(t, output.Bytes())
	if got, want := len(packets), 1; got != want {
		t.Fatalf("packet count = %d, want %d (empty slot must write nothing)", got, want)
	}
	if packets[0].Header.PID != 0x101 {
		t.Fatalf("drained PID = 0x%04X, want later media PID 0x0101", packets[0].Header.PID)
	}
	if len(packets[0].Payload) == 0 || packets[0].Payload[0] != 0xB2 {
		t.Fatalf("drained payload = %v, want [B2]", packets[0].Payload)
	}
}

type shortPacketWriter struct {
	calls int
}

func (w *shortPacketWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls == 2 {
		return len(p) - 1, nil
	}
	return len(p), nil
}

func TestOutputAssemblerKeepsPacketsOnShortWrite(t *testing.T) {
	assembler := newOutputAssembler(astits.NewMuxer(t.Context(), &shortPacketWriter{}))
	writer := mux.NewTSPacketizer(0x100, &assembler.pool)
	emit := func(marker byte) []*astits.Packet {
		t.Helper()
		if err := writer.BeginPES([]byte{0, 0, 1, 0xe0, 0, 0, 0x80, 0, 0}); err != nil {
			t.Fatal(err)
		}
		if err := writer.WritePESPayload(bytes.Repeat([]byte{marker}, mux.TSPacketPayloadCapacity)); err != nil {
			t.Fatal(err)
		}
		if err := writer.EndPES(); err != nil {
			t.Fatal(err)
		}
		packets := append([]*astits.Packet(nil), writer.Packets()...)
		writer.ClearPackets()
		return packets
	}

	packets := emit(0x11)
	slot := newCompletedSlot(assembler.Reserve(), packets[0])
	slot.packets.append(packets[1:])
	err := assembler.Commit(slot)
	if !errors.Is(err, io.ErrShortWrite) || assembler.Len() != 1 {
		t.Fatalf("commit returned %v with %d queued slots", err, assembler.Len())
	}
	emit(0x22)
	if packets[0].Payload[9] != 0x11 || packets[1].Payload[0] != 0x11 {
		t.Fatal("packetizer reused a partially written slot")
	}
}

func TestOutputAssemblerFlushRejectsUnresolvedSlots(t *testing.T) {
	assembler := newOutputAssembler(astits.NewMuxer(context.Background(), &bytes.Buffer{}))
	_ = assembler.Reserve()
	if err := assembler.Flush(); err == nil {
		t.Fatal("flush succeeded with unresolved slot")
	}
}

func demuxAssemblerPackets(t *testing.T, data []byte) []*astits.Packet {
	t.Helper()
	demuxer := astits.NewDemuxer(
		context.Background(),
		bytes.NewReader(data),
		astits.DemuxerOptPacketSize(astits.MpegTsPacketSize),
	)
	var packets []*astits.Packet
	for {
		packet, err := demuxer.NextPacket()
		if err == astits.ErrNoMorePackets {
			return packets
		}
		if err != nil {
			t.Fatal(err)
		}
		packets = append(packets, packet)
	}
}

func testAssemblerPacket(
	pid uint16,
	cc uint8,
	adaptation *astits.PacketAdaptationField,
	payload []byte,
) *astits.Packet {
	return &astits.Packet{
		Header: astits.PacketHeader{
			ContinuityCounter:  cc,
			HasAdaptationField: adaptation != nil,
			HasPayload:         len(payload) > 0,
			PID:                pid,
		},
		AdaptationField: adaptation,
		Payload:         append([]byte(nil), payload...),
	}
}
