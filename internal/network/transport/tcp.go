package transport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

type TcpTransport struct {
	TransportData
	mainConn *net.TCPConn
	conn     map[netip.AddrPort]*net.TCPConn
	readBuf  map[netip.AddrPort][]byte
	connLock *sync.RWMutex
}

func init() {
	RegisterTransport("tcp", func(args ...interface{}) (Transport, error) {
		return NewTcpTransport(), nil
	})
}

func NewTcpTransport() *TcpTransport {
	return &TcpTransport{
		TransportData: *NewTransport(),
		mainConn:      nil,
		conn:          make(map[netip.AddrPort]*net.TCPConn),
		readBuf:       make(map[netip.AddrPort][]byte),
		connLock:      &sync.RWMutex{},
	}
}

func (tcp *TcpTransport) GetName() string {
	return "tcp"
}

func (tcp *TcpTransport) GetType() string {
	return "stream"
}

func (tcp *TcpTransport) WireProtocol() string {
	return "tcp"
}

func (tcp *TcpTransport) IsEncrypted() bool {
	return false
}

func (tcp *TcpTransport) Init(mode string, rAddrPort, lAddrPort netip.AddrPort,
	callback func(Transport, netip.AddrPort)) error {
	if mode == "server" {
		// Do not block
		go func() {
			err := tcp.listen(lAddrPort, callback)
			if err != nil {
				tcp.logger.Error("TCP listen error", "error", err)
			}
		}()
	} else {
		family := "tcp"
		if rAddrPort.Addr().Is6() {
			family = "tcp6"
		}

		dialer := net.Dialer{Timeout: time.Second * 5}
		ctx := context.Background()
		conn, err := dialer.DialTCP(ctx, family, lAddrPort, rAddrPort)
		if err != nil {
			return errors.New("DialTCP error: " + err.Error())
		}
		tcp.mainConn = conn
		tcp.connLock.Lock()
		netipRemote := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
		netipRemote = netip.AddrPortFrom(netipRemote.Addr().Unmap(), netipRemote.Port())
		tcp.logger.Debug("TCP connected", "netipRemote", netipRemote)
		tcp.conn[netipRemote] = conn
		tcp.readBuf[netipRemote] = make([]byte, NETBUFSIZE)
		tcp.connLock.Unlock()
		tcp.logger.Info("Connected to", "server", rAddrPort, "from", conn.LocalAddr().String())
	}

	return nil
}

func (tcp *TcpTransport) listen(addrPort netip.AddrPort, callback func(Transport, netip.AddrPort)) error {
	tcp.logger.Info("Listen for connection", "on", addrPort.String())
	listen, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addrPort))
	if err != nil {
		return err
	}

	for {
		tcpconn, err := listen.AcceptTCP()
		if err != nil {
			tcp.logger.Error("listen", "error", err)
			break
		}

		err = tcpconn.SetNoDelay(true)
		if err != nil {
			tcp.logger.Error("SetNoDelay", "error", err)
		}
		err = tcpconn.SetLinger(0)
		if err != nil {
			tcp.logger.Error("SetLinger", "error", err)
		}
		addrPort := tcpconn.RemoteAddr().(*net.TCPAddr).AddrPort()
		// unmap this AddrPort
		addrPort = netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port())

		tcp.logger.Info("New TCP connection from", "addr", addrPort)
		tcp.connLock.Lock()
		tcp.conn[addrPort] = tcpconn
		tcp.readBuf[addrPort] = make([]byte, NETBUFSIZE)
		tcp.connLock.Unlock()
		go callback(tcp, addrPort)
	}
	err = listen.Close()
	if err != nil {
		tcp.logger.Error("listen socket is closed", "error", err)
	}
	return nil
}

func (tcp *TcpTransport) Send(addr netip.AddrPort, buf *Message) error {
	tcp.connLock.RLock()
	tcpconn, ok := tcp.conn[addr]
	tcp.connLock.RUnlock()
	if !ok {
		return errors.New("No such client connection: " + addr.String())
	}

	n := len(*buf)
	if tcp.logger.DebugEnabled() {
		tcp.logger.Debug("Send data to network", "len", n)
	}
	l, err := tcpconn.Write(*buf)
	if err != nil {
		return err
	}
	if l < n {
		return errors.New("TCP sent less data: " + strconv.Itoa(l) + " != " + strconv.Itoa(n))
	}
	return nil
}

func (tcp *TcpTransport) Receive(addr netip.AddrPort) (Message, int, error) {
	tcp.connLock.RLock()
	tcpconn, ok := tcp.conn[addr]
	b, okBuf := tcp.readBuf[addr]
	tcp.connLock.RUnlock()
	if !ok {
		return nil, 0, errors.New("No such client connection: " + addr.String())
	}
	if !okBuf || len(b) == 0 {
		return nil, 0, errors.New("No receive buffer for client connection: " + addr.String())
	}

	l, err := tcpconn.Read(b)
	if err != nil {
		return nil, 0, err
	}

	if tcp.logger.DebugEnabled() {
		tcp.logger.Debug("Got data", "len", l, "from", addr)
	}
	msg := Message(b)[:l]
	return msg, l, nil
}

func (tcp *TcpTransport) CloseClient(addr netip.AddrPort) error {
	tcp.logger.Debug("TCP CloseClient", "addr", addr)
	tcp.connLock.RLock()
	tcpconn, ok := tcp.conn[addr]
	tcp.connLock.RUnlock()
	if !ok {
		return errors.New("No such client connection: " + addr.String())
	}

	err := tcpconn.Close()
	if err != nil {
		return err
	}
	tcp.connLock.Lock()
	delete(tcp.conn, addr)
	delete(tcp.readBuf, addr)
	tcp.connLock.Unlock()
	return nil
}

func (tcp *TcpTransport) Close() error {
	tcp.logger.Info("TCP Transport Close")
	if tcp.mainConn != nil {
		err := tcp.mainConn.Close()
		if err != nil {
			return err
		}
	}

	return nil
}
