package clients

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net/netip"
	"strconv"

	"github.com/sem-hub/snake-net/internal/crypt"

	"github.com/sem-hub/snake-net/internal/network/transport"
	//lint:ignore ST1001 reason: it's safer to use . import here to avoid name conflicts
	. "github.com/sem-hub/snake-net/internal/protocol/header"
)

var errReadBufContinue = errors.New("continue ReadBuf loop")

func (c *Client) getHeaderInfo(buf []byte) (Header, error) {
	var dataHeader []byte
	if c.t.IsEncrypted() {
		dataHeader = buf
	} else {
		var decrypted [HEADER]byte
		err := c.secrets.EncryptDecryptNoIVInto(decrypted[:], buf[:HEADER])
		if err != nil {
			c.logger.Error("getHeaderInfo decrypt error", "address", c.address, "error", err)
			return Header{}, err
		}
		dataHeader = decrypted[:]
	}

	if len(dataHeader) < HEADER {
		c.logger.Error("getHeaderInfo short header", "address", c.address, "len", len(dataHeader))
		return Header{}, errors.New("short header")
	}

	calculatedCRC := crc32.ChecksumIEEE(dataHeader[:5])
	receivedCRC := binary.BigEndian.Uint32(dataHeader[5:9])
	if receivedCRC != calculatedCRC {
		c.logger.Error("getHeaderInfo CRC32 error", "address", c.address, "crc", receivedCRC, "calculated", calculatedCRC)
		return Header{}, errors.New("CRC32 mismatch")
	}

	return Header{
		Size:  binary.BigEndian.Uint16(dataHeader[0:2]),
		Seq:   binary.BigEndian.Uint16(dataHeader[2:4]),
		Flags: Cmd(dataHeader[4]),
	}, nil
}

// TransportReadLoop continuously reads data from the network into the client's buffer
// and sends a signal to bufSignal when data is available
func (c *Client) TransportReadLoop(address netip.AddrPort) {
	if c.logger.DebugEnabled() {
		c.logger.Debug("ReadLoop", "address", address)
	}
	// read data from network into c.buf
	// when data is available, send signal to c.bufSignal
	// main loop will read data from c.buf
	go func() {
		for {
			if c.logger.DebugEnabled() {
				c.logger.Debug("client ReadLoop waiting for data", "address", address)
			}
			// Contract: only this goroutine calls Receive() for a given client connection. (One reader contract)
			msg, n, err := c.t.Receive(address)
			if err != nil {
				c.logger.Error("client ReadLoop Receive error", "err", err)
				// We got an error. Mostly it will EOF(XXX), so close and remove the client
				c.SetClientState(NotFound)
				errClose := c.Close()
				if errClose != nil {
					c.logger.Error("client ReadLoop Close error", "err", errClose)
				}
				break
			}

			// We got some data, reset ping timer
			if c.pinger != nil {
				c.pinger.ResetPingTimer()
			}

			c.bufLock.Lock()
			if c.bufOffset > 0 && c.bufSize+n > len(c.buf) {
				copy(c.buf, c.buf[c.bufOffset:c.bufSize])
				c.bufSize -= c.bufOffset
				c.bufOffset = 0
			}
			if c.bufSize+n > len(c.buf) {
				c.logger.Error("client ReadLoop buffer overflow", "len", n, "bufSize", c.bufSize, "capacity", len(c.buf), "address", address)
				c.bufSize = c.bufOffset
				c.bufOffset = 0
				c.t.Release(msg)
				c.bufLock.Unlock()
				continue
			}
			// Write to the end of the buffer
			if c.logger.DebugEnabled() {
				c.logger.Debug("client ReadLoop put in buf", "len", n, "bufSize", c.bufSize, "address", address)
			}
			copy(c.buf[c.bufSize:c.bufSize+n], msg[:n])
			c.bufSize += n
			c.t.Release(msg)
			if n > 0 {
				c.bufSignal.Signal()
			}
			c.bufLock.Unlock()
			if c.logger.DebugEnabled() {
				c.logger.Debug("client ReadLoop put", "len", n, "from", address)
			}
		}
		if c.logger.DebugEnabled() {
			c.logger.Debug("client ReadLoop exits", "address", address)
		}
	}()
}

// ReadBuf reads one full message from client's buffer
// reqSize - minimal size to read (usually HEADER size)
func (c *Client) ReadBuf(reqSize int) (transport.Message, error) {
	return c.readBuf(reqSize, false)
}

func (c *Client) ReadDataBuf(reqSize int) (transport.Message, error) {
	return c.readBuf(reqSize, true)
}

func (c *Client) readBuf(reqSize int, pooled bool) (transport.Message, error) {
	neededSize := reqSize
	for {
		if c.logger.DebugEnabled() {
			c.logger.Debug("client ReadBuf", "address", c.address, "bufSize", c.bufSize, "bufOffset", c.bufOffset,
				"reqSize", neededSize)
		}
		// If we need to wait for data
		c.bufLock.Lock()
		lastSize := 0
		var packet []byte
		var inOOOBuffer bool
		for {
			packet, inOOOBuffer = c.oooBuffer[c.seqIn]
			// Check if we have an out-of-order packet for the current sequence number.
			//  And remove any nil packets for the current sequence number.
			//  nil indicates that the packet was already processed (PacketNotFound processed immediately).
			for inOOOBuffer && packet == nil {
				delete(c.oooBuffer, c.seqIn)
				c.seqIn++
				if c.seqIn == 0 {
					c.seqIn = 1
				}
				packet, inOOOBuffer = c.oooBuffer[c.seqIn]
			}
			// We have enought data. Proceed to process it.
			if inOOOBuffer || c.bufSize-c.bufOffset >= neededSize {
				break
			}
			if c.IsClosed() {
				c.bufLock.Unlock()
				return nil, errors.New("client is closed")
			}
			// We have not enought data in the buffer (c.bufSize-c.bufOffset < neededSize), wait for more
			lastSize = c.bufSize
			c.bufSignal.Wait()
		}
		if !inOOOBuffer {
			if c.bufSize-c.bufOffset < HEADER {
				c.bufLock.Unlock()
				return nil, errors.New("incomplete header in buffer")
			}
			packet = c.buf[c.bufOffset : c.bufOffset+HEADER]
		}

		header, err := c.getHeaderInfo(packet[:HEADER])
		if err != nil {
			c.logger.Error("client ReadBuf: getHeaderInfo error", "address", c.address, "error", err)
			if !inOOOBuffer {
				c.bufSize = 0
				c.bufOffset = 0
			} else {
				delete(c.oooBuffer, c.seqIn)
			}
			c.saveErrorMetrics(false)

			c.bufLock.Unlock()
			return nil, err
		}
		if c.logger.DebugEnabled() {
			c.logger.Debug("client ReadBuf after reading", "address", c.address, "lastSize", lastSize, "bufSize", c.bufSize, "bufOffset", c.bufOffset)
		}

		addSize := 0
		if !c.secrets.SignatureEngine.IsActive() {
			header.Flags |= NoSignature
		}
		if c.secrets.SignatureEngine != nil && (header.Flags&NoSignature) == 0 {
			addSize = int(c.secrets.SignatureEngine.SignLen())
		}
		if int(header.Size) < addSize || HEADER+int(header.Size) > BUFSIZE {
			if !inOOOBuffer {
				c.bufSize = 0
				c.bufOffset = 0
			} else {
				delete(c.oooBuffer, c.seqIn)
			}
			c.saveErrorMetrics(false)

			c.bufLock.Unlock()
			return nil, errors.New("invalid message size. addsize: " + strconv.Itoa(int(addSize)))
		}

		if c.logger.DebugEnabled() {
			c.logger.Debug("client ReadBuf size", "address", c.address, "size", header.Size)
		}
		packetSize := HEADER + int(header.Size)
		if !inOOOBuffer && packetSize > c.bufSize-c.bufOffset {
			c.saveErrorMetrics(false)
			neededSize = packetSize
			c.bufLock.Unlock()
			if c.logger.DebugEnabled() {
				c.logger.Debug("client Readbuf: incomplete message", "address", c.address, "needed", HEADER+int(header.Size)+addSize, "have", c.bufSize-c.bufOffset)
			}
			continue
		}
		if inOOOBuffer {
			delete(c.oooBuffer, c.seqIn)
		} else {
			packet = c.buf[c.bufOffset : c.bufOffset+packetSize]
		}
		// Set flags for NoEncryption and NoSignature if transport already does it
		if c.t.IsEncrypted() {
			header.Flags |= NoEncryption
			header.Flags |= NoSignature
		}

		if c.logger.DebugEnabled() {
			c.logger.Debug("client ReadBuf seq", "address", c.address, "seq", header.Seq, "expected", c.seqIn)
		}
		c.saveMetrics(HEADER+int(header.Size), false)
		// Sanity check of header.Size
		if !inOOOBuffer && (header.Size == 0 || HEADER+int(header.Size) > BUFSIZE) {
			c.removeThePacketFromBuffer(HEADER + int(header.Size))
			c.saveErrorMetrics(false)

			c.bufLock.Unlock()
			return nil, errors.New("invalid message size. header size: " + strconv.Itoa(int(header.Size)))
		}
		// Out of order or lost packets processing
		if header.Seq != c.seqIn {
			if c.oooPackets == 0 {
				if c.logger.DebugEnabled() {
					c.logger.Debug("client ReadBuf: invalid sequence number", "seq", header.Seq,
						"expected", c.seqIn, "address", c.address, "oooPackets", c.oooPackets)
				}
			} else {
				c.logger.Warn("client ReadBuf: still invalid sequence number", "seq", header.Seq,
					"expected", c.seqIn, "address", c.address, "oooPackets", c.oooPackets)
			}
			c.saveErrorMetrics(true)
			// We need to process PacketNotFound command immediately here. It makes sence only for out-of-order state.
			if (header.Flags & CmdMask) == PacketNotFound {
				var msg transport.Message
				if pooled {
					msg = c.acquireReadBuffer(int(header.Size))
				} else {
					msg = make([]byte, header.Size)
				}
				plainStart := msg
				copy(msg, packet[HEADER:packetSize])

				msg, err = c.processCommand(header.Flags, msg, header.Size, header.Seq, !inOOOBuffer)
				if pooled {
					c.releaseReadBuffer(plainStart)
				}
				if errors.Is(err, errReadBufContinue) {
					neededSize = HEADER
					continue
				}
				return msg, err
			}
			// We still hold lock here. Unlock inside the function.
			_, err = c.processOOOP(header.Size, header.Seq, packet, !inOOOBuffer)
			if errors.Is(err, errReadBufContinue) {
				neededSize = HEADER
				continue
			}
			return nil, err
		} else {
			// Restore order, stop retransmission requests and reset OOO state.
			c.stopReaskTimerLocked()
			c.reaskedPackets[header.Seq] = 0
			if c.oooPackets > 0 {
				c.oooPackets = 0
				c.logger.Info("client ReadBuf: restored order", "address", c.address, "seq", header.Seq)
			}
		}
		c.seqIn++
		if c.seqIn == 0 {
			c.seqIn = 1
			c.logger.Info("client ReadBuf: sequence number wrapped around", "address", c.address)
		}

		// msg is a plain data on finish: no header, no padding etc.
		var msg []byte
		if pooled {
			msg = c.acquireReadBuffer(int(header.Size))
		} else {
			msg = make([]byte, header.Size)
		}
		plainStart := msg
		copy(msg, packet[HEADER:packetSize])

		if (header.Flags & CmdMask) != NoneCmd {
			if c.logger.DebugEnabled() {
				c.logger.Debug("client ReadBuf process command", "address", c.address.String(), "flags", header.Flags)
			}
			msg, err = c.processCommand(header.Flags, msg, header.Size, header.Seq, !inOOOBuffer)
			if pooled {
				c.releaseReadBuffer(plainStart)
			}
			if errors.Is(err, errReadBufContinue) {
				neededSize = HEADER
				continue
			}
			return msg, err
		}

		if header.Size == 0 {
			c.logger.Error("Only header in packet and it's not command. Ignore it", "address", c.address)
			if !inOOOBuffer {
				c.removeThePacketFromBuffer(HEADER)
			}
			c.saveErrorMetrics(false)

			c.bufLock.Unlock()
			return nil, errors.New("plain header and not command. Ignore")
		}

		/* Remove the packet from buffer */
		if !inOOOBuffer {
			c.removeThePacketFromBuffer(packetSize)
		}
		if c.bufSize < 0 {
			c.logger.Error("client ReadBuf: ", "address", c.address, "bufSize", c.bufSize)
			c.bufSize = 0
			c.saveErrorMetrics(false)
			c.bufLock.Unlock()
			return nil, errors.New("bad buffer size (<0)")
		}
		// Finished working with buf, unlock
		c.bufLock.Unlock()

		if !c.t.IsEncrypted() && (header.Flags&NoEncryption) == 0 {
			msg, err = c.secrets.DecryptAndVerify(msg, header.Size, header.Flags)
			if err != nil {
				if pooled {
					c.releaseReadBuffer(plainStart)
				}
				c.logger.Error("ReadBuf: DecryptAndVerify error", "address", c.address, "error", err)
				return nil, errors.New("decrypt&verify error")
			}
			if pooled && len(msg) > 0 && &msg[0] != &plainStart[0] {
				copy(plainStart, msg)
				msg = plainStart[:len(msg)]
			}
		}

		// Unpad if needed
		if (header.Flags & WithPadding) != 0 {
			msg, err = crypt.UnPad(msg)
			if err != nil {
				if pooled {
					c.releaseReadBuffer(plainStart)
				}
				c.logger.Error("ReadBuf: UnPadding error", "address", c.address, "error", err)
				return nil, errors.New("unpadding error")
			}
		}

		return msg, nil
	}
}
