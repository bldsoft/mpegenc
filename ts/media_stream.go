package ts

import (
	"fmt"

	"github.com/bldsoft/mpegenc/internal/go-astits"

	"github.com/bldsoft/mpegenc/internal/utils"
	"github.com/bldsoft/mpegenc/ts/codecs"
	"github.com/bldsoft/mpegenc/ts/packets"
)

type mediaStream struct {
	pid         uint16
	streamType  astits.StreamType
	sink        *outputAligner
	pes         packets.PESCollector
	transformer codecs.MediaTransformer
}

func newMediaStream(
	pid uint16,
	streamType astits.StreamType,
	sink *outputAligner,
	transformer codecs.MediaTransformer,
) *mediaStream {
	return &mediaStream{
		pid:         pid,
		streamType:  streamType,
		sink:        sink,
		transformer: transformer,
	}
}

func (s *mediaStream) Active() bool {
	return s.pes.Active()
}

// Consume feeds one input packet through the pipeline under the output slot
// reserved for it.
func (s *mediaStream) Consume(
	token utils.CommitToken,
	packet *astits.Packet,
) error {
	if packet == nil {
		return fmt.Errorf("media stream PID 0x%04X: nil packet", s.pid)
	}
	if packet.Header.PID != s.pid {
		return fmt.Errorf(
			"media stream PID 0x%04X: received packet for PID 0x%04X",
			s.pid,
			packet.Header.PID,
		)
	}
	if err := s.sink.registerInputPacket(token, packet); err != nil {
		return err
	}

	// Pipeline will produce slots on its own via the transformer
	return s.pes.Consume(packet.Header.PayloadUnitStartIndicator, packet.Payload, s.transformer)
}

func (s *mediaStream) Flush() error {
	if err := s.pes.Flush(s.transformer); err != nil {
		return err
	}
	if err := s.transformer.Flush(); err != nil {
		return err
	}
	return s.sink.flush()
}
