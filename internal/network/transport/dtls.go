//go:build dtls

package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	mdtls "github.com/pion/dtls/v3"
)

type DtlsTransport struct {
	TransportData
	mainConn       *mdtls.Conn
	listener       net.Listener
	conn           map[netip.AddrPort]*mdtls.Conn
	connLock       *sync.RWMutex
	receiveBufPool chan []byte
}

func init() {
	RegisterTransport("dtls", func(args ...interface{}) (Transport, error) {
		return NewDtlsTransport(), nil
	})
}

func NewDtlsTransport() *DtlsTransport {
	transport := &DtlsTransport{
		TransportData: *NewTransport(),
		mainConn:      nil,
		conn:          make(map[netip.AddrPort]*mdtls.Conn),
		connLock:      &sync.RWMutex{},
	}
	transport.receiveBufPool = make(chan []byte, 32)
	return transport
}

func (dtls *DtlsTransport) GetName() string {
	return "dtls"
}

func (dtls *DtlsTransport) GetType() string {
	return "datagram"
}

func (dtls *DtlsTransport) WireProtocol() string {
	return "udp"
}

func (dtls *DtlsTransport) IsEncrypted() bool {
	return true
}

func (dtls *DtlsTransport) Init(mode string, rAddrPort, lAddrPort netip.AddrPort,
	callback func(Transport, netip.AddrPort)) error {
	cert, err := getCert()
	if err != nil {
		return errors.New("cannot load TLS certificate and key files")
	}

	dtlsConfig := &mdtls.Config{
		Certificates:         []tls.Certificate{*cert},
		InsecureSkipVerify:   true,
		ExtendedMasterSecret: mdtls.RequireExtendedMasterSecret,
	}

	if mode == "server" {
		// Do not block
		go func() {
			dtls.listen(net.UDPAddrFromAddrPort(lAddrPort), dtlsConfig, callback)
		}()
	} else {
		family := "udp"
		if rAddrPort.Addr().Is6() {
			family = "udp6"
		}

		packetConn, err := net.ListenUDP(family, nil)
		if err != nil {
			return errors.New("DTLS UDP listen error: " + err.Error())
		}
		dtls.setSocketBuffers(packetConn)

		// Connect to a DTLS server.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		dtlsConn, err := mdtls.ClientWithOptions(
			packetConn,
			net.UDPAddrFromAddrPort(rAddrPort),
			mdtls.WithCertificates(dtlsConfig.Certificates...),
			mdtls.WithInsecureSkipVerify(dtlsConfig.InsecureSkipVerify),
			mdtls.WithExtendedMasterSecret(dtlsConfig.ExtendedMasterSecret),
		)
		if err != nil {
			_ = packetConn.Close()
			return errors.New("DTLS Dial error: " + err.Error())
		}
		if err = dtlsConn.HandshakeContext(ctx); err != nil {
			_ = dtlsConn.Close()
			return errors.New("DTLS Handshake error: " + err.Error())
		}

		addrPort := dtlsConn.RemoteAddr().(*net.UDPAddr).AddrPort()
		// unmap this AddrPort
		addrPort = netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port())

		dtls.mainConn = dtlsConn
		dtls.connLock.Lock()
		dtls.conn[addrPort] = dtlsConn
		dtls.connLock.Unlock()
		dtls.logger.Info("Connected to", "server", rAddrPort, "from", dtlsConn.LocalAddr().String())
	}

	return nil
}

func (dtls *DtlsTransport) listen(addrPort *net.UDPAddr, mdtlsConfig *mdtls.Config, callback func(Transport, netip.AddrPort)) error {
	dtls.logger.Info("Listen for connection", "on", addrPort)
	listen, err := mdtls.ListenWithOptions(
		"udp",
		addrPort,
		mdtls.WithCertificates(mdtlsConfig.Certificates...),
		mdtls.WithInsecureSkipVerify(mdtlsConfig.InsecureSkipVerify),
		mdtls.WithExtendedMasterSecret(mdtlsConfig.ExtendedMasterSecret),
		mdtls.WithListenConfig(net.ListenConfig{Control: setDTLSSocketBuffers}),
	)
	if err != nil {
		return err
	}
	dtls.connLock.Lock()
	dtls.listener = listen
	dtls.connLock.Unlock()

	for {
		conn, err := listen.Accept()
		if err != nil {
			dtls.logger.Error("listen", "error", err)
			break
		}
		dtls.logger.Info("New UDP connection from", "addr", addrPort.String())

		dtlsConn, ok := conn.(*mdtls.Conn)
		if !ok {
			dtls.logger.Error("listen: unexpected connection type")
			continue
		}

		// Run handshake in a separate goroutine so the accept loop is not blocked
		go func(dtlsConn *mdtls.Conn) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			err := dtlsConn.HandshakeContext(ctx)
			if err != nil {
				dtls.logger.Error("DTLS Handshake error", "from", dtlsConn.RemoteAddr().(*net.UDPAddr).AddrPort(), "error", err)
				return
			}

			addrPort := dtlsConn.RemoteAddr().(*net.UDPAddr).AddrPort()
			// unmap this AddrPort
			addrPort = netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port())

			dtls.logger.Info("Handshake completed for connection from", "addr", addrPort)

			dtls.connLock.Lock()
			dtls.conn[addrPort] = dtlsConn
			dtls.connLock.Unlock()
			go callback(dtls, addrPort)
		}(dtlsConn)
	}
	errClose := listen.Close()
	if errClose != nil {
		dtls.logger.Error("listen Close", "error", errClose)
	}
	return nil
}

func (dtls *DtlsTransport) setSocketBuffers(conn *net.UDPConn) {
	if err := conn.SetReadBuffer(udpSocketBufferSize); err != nil {
		dtls.logger.Warn("DTLS SetReadBuffer failed", "error", err, "size", udpSocketBufferSize)
	}
	if err := conn.SetWriteBuffer(udpSocketBufferSize); err != nil {
		dtls.logger.Warn("DTLS SetWriteBuffer failed", "error", err, "size", udpSocketBufferSize)
	}
}

func (dtls *DtlsTransport) Send(addr netip.AddrPort, buf *Message) error {
	dtls.connLock.RLock()
	dtlsconn, ok := dtls.conn[addr]
	dtls.connLock.RUnlock()
	if !ok {
		return errors.New("No such client connection: " + addr.String())
	}

	n := len(*buf)
	if dtls.logger.DebugEnabled() {
		dtls.logger.Debug("Send data to network", "len", n)
	}
	l, err := dtlsconn.Write(*buf)
	if err != nil {
		return err
	}
	if l < n {
		return errors.New("TCP sent less data: " + strconv.Itoa(l) + " != " + strconv.Itoa(n))
	}
	return nil
}

func (dtls *DtlsTransport) Receive(addr netip.AddrPort) (Message, int, error) {
	dtls.connLock.RLock()
	dtlsconn, ok := dtls.conn[addr]
	dtls.connLock.RUnlock()
	if !ok {
		return nil, 0, errors.New("No such client connection: " + addr.String())
	}

	b := dtls.acquireReceiveBuffer()
	l, err := dtlsconn.Read(b)
	if err != nil {
		dtls.releaseReceiveBuffer(b)
		return nil, 0, err
	}

	if dtls.logger.DebugEnabled() {
		dtls.logger.Debug("Got data", "len", l, "from", addr)
	}
	msg := Message(b)[:l]
	return msg, l, nil
}

func (dtls *DtlsTransport) Release(msg Message) {
	dtls.releaseReceiveBuffer(msg)
}

func (dtls *DtlsTransport) acquireReceiveBuffer() []byte {
	select {
	case buf := <-dtls.receiveBufPool:
		return buf[:cap(buf)]
	default:
		return make([]byte, NETBUFSIZE)
	}
}

func (dtls *DtlsTransport) releaseReceiveBuffer(buf []byte) {
	select {
	case dtls.receiveBufPool <- buf[:cap(buf)]:
	default:
	}
}

func (dtls *DtlsTransport) CloseClient(addr netip.AddrPort) error {
	dtls.logger.Debug("DTLS CloseClient", "addr", addr)
	dtls.connLock.RLock()
	dtlsconn, ok := dtls.conn[addr]
	dtls.connLock.RUnlock()
	if !ok {
		return errors.New("No such client connection: " + addr.String())
	}

	err := dtlsconn.Close()
	if err != nil {
		return err
	}
	dtls.connLock.Lock()
	delete(dtls.conn, addr)
	dtls.connLock.Unlock()
	return nil
}

func (dtls *DtlsTransport) Close() error {
	dtls.logger.Info("DTLS Transport Close")

	// Close all active client connections so pion/dtls internal goroutines
	// (FSM + read loop per connection) are properly terminated.
	dtls.connLock.Lock()
	for addr, dtlsconn := range dtls.conn {
		if err := dtlsconn.Close(); err != nil {
			dtls.logger.Error("DTLS Close client conn", "addr", addr, "error", err)
		}
		delete(dtls.conn, addr)
	}
	listener := dtls.listener
	dtls.connLock.Unlock()

	// Close the listener: unblocks Accept() in the listen goroutine via doneCh.
	if listener != nil {
		if err := listener.Close(); err != nil {
			dtls.logger.Error("DTLS listener Close", "error", err)
		}
	}

	if dtls.mainConn != nil {
		if err := dtls.mainConn.Close(); err != nil {
			return err
		}
	}

	return nil
}
