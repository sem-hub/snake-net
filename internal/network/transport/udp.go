package transport

import (
	"errors"
	"net"
	"net/netip"
	"sync"
)

type UdpTransport struct {
	TransportData
	mainConn         *net.UDPConn
	connectedClients map[netip.AddrPort]bool // This field is used to track active clients.
	packetBuf        map[netip.AddrPort]*udpPacketQueue
	packetBufLock    *sync.Mutex
	packetBufCond    *sync.Cond
	receiveBufPool   chan []byte
	hasError         bool
}

const (
	udpSocketBufferSize = 4 * 1024 * 1024
)

type udpPacketQueue struct {
	packets []Message
	head    int
}

func (q *udpPacketQueue) push(packet Message) {
	q.packets = append(q.packets, packet)
}

func (q *udpPacketQueue) pop() Message {
	packet := q.packets[q.head]
	q.packets[q.head] = nil
	q.head++
	if q.head == len(q.packets) {
		q.packets = q.packets[:0]
		q.head = 0
	}
	return packet
}

func init() {
	RegisterTransport("udp", func(args ...interface{}) (Transport, error) {
		return NewUdpTransport(), nil
	})
}

func NewUdpTransport() *UdpTransport {
	udpTransport := UdpTransport{
		TransportData:    *NewTransport(),
		mainConn:         nil,
		connectedClients: make(map[netip.AddrPort]bool),
		packetBuf:        make(map[netip.AddrPort]*udpPacketQueue),
		packetBufLock:    &sync.Mutex{},
		hasError:         false,
	}
	udpTransport.packetBufCond = sync.NewCond(udpTransport.packetBufLock)
	udpTransport.receiveBufPool = make(chan []byte, 256)
	return &udpTransport
}

func (udp *UdpTransport) GetName() string {
	return "udp"
}

func (udp *UdpTransport) GetType() string {
	return "datagram"
}

func (udp *UdpTransport) WireProtocol() string {
	return "udp"
}

func (udp *UdpTransport) IsEncrypted() bool {
	return false
}

func (udp *UdpTransport) Init(mode string, rAddrPort, lAddrPort netip.AddrPort,
	callback func(Transport, netip.AddrPort)) error {

	if mode == "server" {
		udp.logger.Info("Listen for connection", "on", lAddrPort.String())
	}
	var err error
	udp.mainConn, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(lAddrPort))
	if err != nil {
		return err
	}
	if mode == "client" {
		udp.packetBufLock.Lock()
		udp.connectedClients[rAddrPort] = true
		udp.packetBufLock.Unlock()
	}

	err = udp.mainConn.SetReadBuffer(udpSocketBufferSize)
	if err != nil {
		udp.logger.Warn("UDP SetReadBuffer failed", "error", err, "size", udpSocketBufferSize)
	}
	err = udp.mainConn.SetWriteBuffer(udpSocketBufferSize)
	if err != nil {
		udp.logger.Warn("UDP SetWriteBuffer failed", "error", err, "size", udpSocketBufferSize)
	}

	go udp.runReadLoop(callback)

	return nil
}

func (udp *UdpTransport) runReadLoop(callback func(Transport, netip.AddrPort)) {
	for {
		newConnection := false
		buf := udp.acquireReceiveBuffer()
		l, addrPort, err := udp.mainConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			udp.releaseReceiveBuffer(buf)
			udp.logger.Error("UDP ReadFrom", "error", err)
			udp.packetBufLock.Lock()
			udp.hasError = true
			udp.packetBufCond.Broadcast()
			udp.packetBufLock.Unlock()
			break
		}

		// We must use unmaped address for consistency
		addrPort = netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port())

		if udp.logger.DebugEnabled() {
			udp.logger.Debug("UDP read from connection", "len", l, "from", addrPort)
		}

		udp.packetBufLock.Lock()
		if _, ok := udp.connectedClients[addrPort]; !ok {
			newConnection = true
			udp.connectedClients[addrPort] = true
		} else {
			newConnection = false
		}
		queue := udp.packetBuf[addrPort]
		if queue == nil {
			queue = &udpPacketQueue{packets: make([]Message, 0, 32)}
			udp.packetBuf[addrPort] = queue
		}
		queue.push(buf[:l])
		udp.packetBufCond.Broadcast()
		udp.packetBufLock.Unlock()
		if udp.logger.DebugEnabled() {
			udp.logger.Debug("UDP put into buffer", "len", l, "from", addrPort)
		}
		if newConnection {
			if callback == nil {
				udp.logger.Debug("UDP Listen: No callback for client connection")
				continue
			}
			go callback(udp, addrPort)
		}
	}
	udp.logger.Debug("UDP runReadLoop returns")
}

func (udp *UdpTransport) Send(addrPort netip.AddrPort, msg *Message) error {
	n := len(*msg)

	if udp.logger.DebugEnabled() {
		udp.logger.Debug("UDP Send data", "len", n, "to", addrPort)
	}
	l, err := udp.mainConn.WriteToUDPAddrPort(*msg, addrPort)
	if err != nil {
		return err
	}
	if l != n {
		return errors.New("UDP sent less data")
	}
	return nil
}
func (udp *UdpTransport) Receive(addrPort netip.AddrPort) (Message, int, error) {
	// If we have buffered packets for this addr
	var queue *udpPacketQueue

	if udp.logger.DebugEnabled() {
		udp.logger.Debug("UDP Receive waiting for data", "fromAddr", addrPort)
	}
	udp.packetBufLock.Lock()
	for {
		var ok bool
		// If we don't have data in buffer for the client, wait for them
		queue, ok = udp.packetBuf[addrPort]
		// If transport-level error happened (closed connection mostly)
		if udp.hasError {
			break
		}
		if !udp.connectedClients[addrPort] {
			udp.packetBufLock.Unlock()
			return nil, 0, errors.New("UDP client connection closed")
		}
		// If we have buffered packets -> proceed them, do not wait
		if ok && len(queue.packets)-queue.head > 0 {
			break
		}
		udp.packetBufCond.Wait()
	}
	if udp.hasError {
		udp.packetBufLock.Unlock()
		return nil, 0, errors.New("UDP transport error happened")
	}
	// Refresh bufArray in case it changed
	queue = udp.packetBuf[addrPort]
	buf := queue.pop()
	if udp.logger.DebugEnabled() {
		udp.logger.Debug("UDP ReadFrom (from buf)", "len", len(buf), "fromAddr", addrPort)
	}
	udp.packetBufLock.Unlock()
	return buf, len(buf), nil
}

func (udp *UdpTransport) Release(msg Message) {
	udp.releaseReceiveBuffer(msg)
}

func (udp *UdpTransport) acquireReceiveBuffer() []byte {
	select {
	case buf := <-udp.receiveBufPool:
		return buf[:cap(buf)]
	default:
		return make([]byte, NETBUFSIZE)
	}
}

func (udp *UdpTransport) releaseReceiveBuffer(buf []byte) {
	select {
	case udp.receiveBufPool <- buf[:cap(buf)]:
	default:
	}
}

func (udp *UdpTransport) CloseClient(addrPort netip.AddrPort) error {
	udp.logger.Debug("UDP CloseClient", "address", addrPort)
	udp.packetBufLock.Lock()
	delete(udp.connectedClients, addrPort)
	delete(udp.packetBuf, addrPort)
	udp.packetBufCond.Broadcast()
	udp.packetBufLock.Unlock()
	return nil
}

func (udp *UdpTransport) Close() error {
	udp.logger.Info("UDP Transport Close")
	if udp.mainConn != nil {
		err := udp.mainConn.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
