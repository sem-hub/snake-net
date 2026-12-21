package clients

import (
	"errors"
	"time"

	"github.com/sem-hub/snake-net/internal/network/transport"
	//lint:ignore ST1001 reason: it's safer to use . import here to avoid name conflicts
	. "github.com/sem-hub/snake-net/internal/protocol/header"
)

const (
	ReaskInterval      = 50 * time.Millisecond
	MaxReasksForClient = 3
	MaxOOOPackets      = 100
)

func (c *Client) reaskTimer(missingSeq uint16, observedSeq uint16) {
	err := c.AskForResend(missingSeq, observedSeq)
	if err != nil {
		c.logger.Error("reaskTimer: Error when ask a packet for retransmittion", "error", err, "seq", missingSeq)
	}
}

// Process special out-of-order packets received from the client
// Executed under bufLock
func (c *Client) processOOOP(n uint16, seq uint16, packet []byte, inReceiveBuffer bool) (transport.Message, error) {
	if isSequenceAhead(seq, c.seqIn) {
		if c.oooBuffer == nil {
			c.oooBuffer = make(map[uint16][]byte)
		}
		if _, exists := c.oooBuffer[seq]; !exists {
			c.oooBuffer[seq] = append([]byte(nil), packet...)
		} else {
			c.logger.Warn("client ReadBuf: duplicate out-of-order packet. Drop.", "seq", seq,
				"expected", c.seqIn, "address", c.address)
		}
		if inReceiveBuffer {
			c.removeThePacketFromBuffer(HEADER + int(n))
		}

		// Did not find any packet in buffer. Wait for it to arrive or for the reask timer to trigger.
		if c.oooPackets == 0 {
			missingSeq := c.seqIn
			c.ooopTimer = time.AfterFunc(ReaskInterval, func() { c.reaskTimer(missingSeq, seq) })
			c.logger.Warn("client ReadBuf: missing packet, setting reask timer", "missingSeq", missingSeq, "observedSeq", seq,
				"address", c.address)
		}

		c.oooPackets++
		// Do not send a request if we have already reasked 3 times or if there are too many out-of-order packets
		if c.reaskedPackets[c.seqIn] >= MaxReasksForClient || c.oooPackets > MaxOOOPackets {
			// Too many out of order packets, ignore the lost packet
			c.logger.Warn("client ReadBuf: too many out of order packets, ignore the sequence number", "seq", c.seqIn,
				"oooPackets", c.oooPackets, "address", c.address)
			if c.ooopTimer != nil {
				c.ooopTimer.Stop()
				c.ooopTimer = nil
			}
			c.seqIn++
			if c.seqIn == 0 {
				c.seqIn = 1
				c.logger.Info("client ReadBuf: sequence number wrapped around", "address", c.address)
			}
			c.oooPackets = 0
			c.reaskedPackets[c.seqIn] = 0
			c.bufLock.Unlock()
			return nil, errors.New("too many out of order packets")
		}
	} else {
		c.logger.Warn("client ReadBuf: duplicate. Drop.", "seq", seq, "expected", c.seqIn, "address", c.address)
		if inReceiveBuffer {
			c.removeThePacketFromBuffer(HEADER + int(n))
		}
	}
	c.bufLock.Unlock()
	return nil, errReadBufContinue
}

func isSequenceAhead(seq, expected uint16) bool {
	distance := seq - expected
	return distance != 0 && distance < 1<<15
}

func (c *Client) AskForResend(seq uint16, observedSeq uint16) error {
	c.bufLock.Lock()
	c.reaskedPackets[seq]++
	oooPackets := c.oooPackets
	c.bufLock.Unlock()

	c.logger.Warn("client AskForResend", "address", c.address, "seq", seq,
		"observedSeq", observedSeq, "oooPackets", oooPackets)

	buf := make([]byte, 4)
	buf[0] = byte(seq >> 8)
	buf[1] = byte(seq & 0xff)
	buf[2] = byte(observedSeq >> 8)
	buf[3] = byte(observedSeq & 0xff)
	return c.Write(&buf, AskForResend|WithPadding)
}
