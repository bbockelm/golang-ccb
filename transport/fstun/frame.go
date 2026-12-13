// Package fstun implements a reliable, ordered, full-duplex byte pipe (a net.Conn)
// carried over a shared directory with NFS-like semantics, for CCB tunneling
// where the inside and outside brokers cannot open a socket to each other. See
// docs/TRANSPORTS.md for the design; §4 there is the normative wire format.
//
// A single directory subtree is one pipe. yamux is layered on top by the caller
// to multiplex the many logical CCB connections; fstun itself is not aware of
// multiplexing -- it delivers one good pipe.
package fstun

import wire "github.com/bbockelm/golang-ccb/transport/frame"

// The frame codec lives in transport/frame, shared with the HTTPS carrier.
// These names keep fstun's code reading as it always has.
type (
	frameType = wire.Type
	frame     = wire.Frame
)

const (
	frameSYN       = wire.SYN
	frameDATA      = wire.DATA
	frameACK       = wire.ACK // payload = uint64 cumulative DATA bytes consumed in the opposite direction
	frameHeartbeat = wire.Heartbeat
	frameFIN       = wire.FIN
	frameError     = wire.Error
	frameROLL      = wire.ROLL // last frame in a segment; payload = uint32 next segment index

	headerLen  = wire.HeaderLen
	maxPayload = wire.MaxPayload
)

var (
	errIncompleteFrame = wire.ErrIncomplete
	errCorruptFrame    = wire.ErrCorrupt
)

func decodeFrame(buf []byte) (frame, int, error) { return wire.Decode(buf) }
