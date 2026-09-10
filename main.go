package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"

	"github.com/bldsoft/mpegenc/internal/go-astits"
	"github.com/bldsoft/mpegenc/sampleaes"
	"github.com/bldsoft/mpegenc/ts"
)

type loggingDiscarder struct{}

func (l *loggingDiscarder) Write(p []byte) (n int, err error) {
	fmt.Printf("Got %d bytes\n", len(p))
	return len(p), nil
}

func main() {
	f, _ := os.Open("ts/testdata/annexb_zero_run_split.ts")
	defer f.Close()
	if err := ts.Encrypt(context.Background(), f, &loggingDiscarder{}, sampleaes.Config{
		Key: []byte("0123456789abcdef"),
		IV:  []byte("0123456789abcdef"),
	}); err != nil {
		log.Fatal(err)
	}
	fmt.Println("Done")
}

func genSyntheticAnnexBStartCodeSplitChunk(path string) error {
	const (
		videoPID          = 0x100
		contPacketES      = 184
		pesTailAfterSplit = 40
	)

	mkPES := func(firstPacketES int, afterZeros byte) []byte {
		size := firstPacketES + contPacketES + pesTailAfterSplit
		payload := bytes.Repeat([]byte{0xAA}, size)
		copy(payload, []byte{0x00, 0x00, 0x00, 0x01, 0x65})

		endOfSplitPacket := firstPacketES + contPacketES
		payload[endOfSplitPacket-2] = 0x00
		payload[endOfSplitPacket-1] = 0x00
		payload[endOfSplitPacket] = afterZeros
		if afterZeros == 0x03 {
			payload[endOfSplitPacket+1] = 0x01
		}
		return payload
	}

	var buf bytes.Buffer
	mux := astits.NewMuxer(context.Background(), &buf)
	if err := mux.AddElementaryStream(astits.PMTElementaryStream{
		ElementaryPID: videoPID,
		StreamType:    astits.StreamTypeH264Video,
	}); err != nil {
		return err
	}
	mux.SetPCRPID(videoPID)

	pes := []struct {
		firstPacketES int
		afterZeros    byte
		header        *astits.PESOptionalHeader
	}{
		{
			firstPacketES: 170,
			afterZeros:    0x03,
			header: &astits.PESOptionalHeader{
				PTS:             &astits.ClockReference{Base: 90000},
				PTSDTSIndicator: astits.PTSDTSIndicatorOnlyPTS,
			},
		},
		{
			firstPacketES: 175,
			afterZeros:    0x07,
			header:        &astits.PESOptionalHeader{},
		},
	}
	for _, p := range pes {
		if _, err := mux.WriteData(&astits.MuxerData{
			PID: videoPID,
			PES: &astits.PESData{
				Data: mkPES(p.firstPacketES, p.afterZeros),
				Header: &astits.PESHeader{
					OptionalHeader: p.header,
				},
			},
		}); err != nil {
			return err
		}
	}

	return os.WriteFile(path, buf.Bytes(), 0o644)
}
