package clients

import (
	"encoding/binary"
	"errors"
	"time"

	"github.com/sem-hub/snake-net/internal/network/transport"
	//lint:ignore ST1001 reason: it's safer to use . import here to avoid name conflicts
	. "github.com/sem-hub/snake-net/internal/protocol/header"
)

const (
	ReaskStartDelay    = 50 * time.Millisecond
	ReaskInterval      = 150 * time.Millisecond
	MaxReasksForClient = 3
	MaxOOOPackets      = 1000
	OOOPacketsForReask = 4
	MaxLostPackets     = 5
)

func (c *Client) stopReaskTimerLocked() {
	c.reaskGeneration++
	if c.ooopTimer != nil {
		c.ooopTimer.Stop()
		c.ooopTimer = nil
	}
}

func (c *Client) scheduleReaskTimerLocked(delay time.Duration, missingSeq uint16, observedSeq uint16) {
	c.stopReaskTimerLocked()
	generation := c.reaskGeneration
	c.ooopTimer = time.AfterFunc(delay, func() {
		c.reaskTimer(generation, missingSeq, observedSeq)
	})
}

func (c *Client) reaskTimer(generation uint64, missingSeq uint16, observedSeq uint16) {
	c.bufLock.Lock()
	if generation != c.reaskGeneration ||
		c.seqIn != missingSeq ||
		c.oooPackets == 0 ||
		c.reaskedPackets[missingSeq] >= MaxReasksForClient {
		c.bufLock.Unlock()
		return
	}
	c.reaskedPackets[missingSeq]++
	oooPackets := c.oooPackets
	c.bufLock.Unlock()

	err := c.sendAskForResend(missingSeq, observedSeq, oooPackets)
	if err != nil {
		c.logger.Error("reaskTimer: Error when ask a packet for retransmittion", "error", err, "seq", missingSeq)
	}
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

	return c.sendAskForResend(seq, observedSeq, oooPackets)
}

func (c *Client) sendAskForResend(seq uint16, observedSeq uint16, oooPackets int) error {
	c.logger.Warn("client AskForResend", "address", c.address, "seq", seq,
		"observedSeq", observedSeq, "oooPackets", oooPackets)

	buf := make([]byte, 4)
	binary.BigEndian.PutUint16(buf[0:2], seq)
	binary.BigEndian.PutUint16(buf[2:4], observedSeq)
	return c.Write(&buf, AskForResend|WithPadding)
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
			c.logger.Error("client ReadBuf: duplicate out-of-order packet. Drop.", "seq", seq,
				"expected", c.seqIn, "address", c.address)
		}
		if inReceiveBuffer {
			c.removeThePacketFromBuffer(HEADER + int(n))
		}

		c.oooPackets++
		// This is the first out-of-order packet, set a timer for sending Reask packet.
		if c.oooPackets == 1 {
			missingSeq := c.seqIn
			c.scheduleReaskTimerLocked(ReaskStartDelay, missingSeq, seq)
			c.logger.Debug("client ReadBuf: first missing packet, setting reask timer", "missingSeq", missingSeq, "observedSeq", seq,
				"address", c.address)
		} else if c.ooopTimer != nil {
			missingSeq := c.seqIn
			c.scheduleReaskTimerLocked(ReaskInterval, missingSeq, seq)
			c.logger.Debug("client ReadBuf: subsequent missing packet, resetting reask timer", "missingSeq", missingSeq, "observedSeq", seq,
				"address", c.address)
		}

		// Send immediatly if we already have enough out-of-order packets
		if c.oooPackets == OOOPacketsForReask+1 {
			missingSeq := c.seqIn
			c.stopReaskTimerLocked()
			c.bufLock.Unlock()

			c.logger.Debug("client ReadBuf: reached threshold for immediate reask", "missingSeq", missingSeq, "observedSeq", seq,
				"address", c.address)

			err := c.AskForResend(missingSeq, seq)
			if err != nil {
				c.logger.Error("OOOP processing: Error when ask a packet for retransmittion", "error", err)
			}
			return nil, errReadBufContinue
		}

		// Ignore the lost packet if we have already reasked for this packet MaxReasksForClient times or
		//  if there are too many any out-of-order packets
		if c.reaskedPackets[c.seqIn] >= MaxReasksForClient || c.oooPackets > MaxOOOPackets {
			// Too many out of order packets, ignore the lost packet
			c.logger.Error("client ReadBuf: too many out of order packets, ignore the sequence number", "seq", c.seqIn,
				"oooPackets", c.oooPackets, "address", c.address)
			c.stopReaskTimerLocked()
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
		c.logger.Error("client ReadBuf: duplicate. Drop.", "seq", seq, "expected", c.seqIn, "address", c.address)
		if inReceiveBuffer {
			c.removeThePacketFromBuffer(HEADER + int(n))
		}
	}
	c.bufLock.Unlock()
	return nil, errReadBufContinue
}
