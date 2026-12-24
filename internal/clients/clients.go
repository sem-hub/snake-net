// Package clients manages client connections and their associated state.
package clients

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sem-hub/snake-net/internal/configs"
	"github.com/sem-hub/snake-net/internal/crypt"

	"github.com/sem-hub/snake-net/internal/network/transport"
	//lint:ignore ST1001 reason: it's safer to use . import here to avoid name conflicts
	. "github.com/sem-hub/snake-net/internal/interfaces"
	//lint:ignore ST1001 reason: it's safer to use . import here to avoid name conflicts
	. "github.com/sem-hub/snake-net/internal/protocol/header"
	"github.com/sem-hub/snake-net/internal/utils"
)

type State int

const (
	BUFSIZE        = 4 * 1024 * 1024 // 4 MB, should be enough for any transport protocol
	SENTBUFFERSIZE = 1024            // count of packets to keep after sending
	SENDQUEUESIZE  = 256
)

const (
	NotFound State = iota
	Connected
	Authenticated
	Ready
	HasData
)

type Client struct {
	logger          *configs.ColorLogger
	address         netip.AddrPort
	tunAddrs        []utils.Cidr
	t               transport.Transport
	state           atomic.Int32
	secrets         *crypt.Secrets
	buf             []byte
	bufLock         *sync.Mutex
	bufSignal       *sync.Cond
	bufSize         int
	bufOffset       int
	seqIn           uint16 // always read/write under bufLock
	seqOut          *atomic.Uint32
	oooPackets      int
	oooBuffer       map[uint16][]byte
	ooopTimer       *time.Timer
	reaskGeneration uint64
	reaskedPackets  map[uint16]int
	sentBuffer      *utils.CircularBuffer
	sendQueueLock   sync.Mutex
	sendQueue       chan sendRequest
	prioSendQueue   chan sendRequest
	sendLoopDone    chan struct{}
	sendBufferPool  chan []byte
	readBufferPool  chan []byte
	closeOnce       sync.Once
	closeErr        error
	closed          atomic.Bool
	id              string
	pinger          *PingerClient
	Metrics
}

type Metrics struct {
	inPkt     atomic.Int64
	outPkt    atomic.Int64
	inBytes   atomic.Int64
	outBytes  atomic.Int64
	oooPkts   atomic.Int64
	errorPkts atomic.Int64
}

type sendRequest struct {
	buf        transport.Message
	seq        uint16
	result     chan error
	isPriority bool
}

var (
	// holds client pointers. Keys are both client IPs and tunnel IPs (points to the same client)
	clients      = map[netip.AddrPort]*Client{}
	clientsLock  sync.RWMutex
	tunAddrs     = map[netip.Addr]*Client{}
	tunAddrsLock sync.RWMutex
	tunIf        TunInterface
)

const (
	defaultTunMTU      = 1500
	udpIPv4MaxPayload  = 1472
	udpIPv6MaxPayload  = 1452
	dtlsRecordOverhead = 13 + 8 + 16
)

func SafeTunMTU(configured int, t transport.Transport, ipv6 bool, secrets *crypt.Secrets) int {
	if configured == 0 {
		configured = defaultTunMTU
	}
	if t == nil {
		return configured
	}

	transportName := t.GetName()
	if transportName != "udp" && transportName != "dtls" {
		return configured
	}

	maxPayload := udpIPv4MaxPayload
	if ipv6 {
		maxPayload = udpIPv6MaxPayload
	}

	overhead := HEADER
	switch transportName {
	case "udp":
		if secrets == nil {
			return configured
		}
		if secrets.Engine != nil {
			overhead += secrets.Engine.GetOverhead()
		}
		if secrets.SignatureEngine != nil && secrets.SignatureEngine.IsActive() {
			overhead += int(secrets.SignatureEngine.SignLen())
		}
	case "dtls":
		// Reserve enough space for the largest default DTLS AEAD record:
		// record header, explicit GCM nonce and authentication tag.
		overhead += dtlsRecordOverhead
	}

	maxTunMTU := maxPayload - overhead
	if configured > maxTunMTU {
		return maxTunMTU
	}
	return configured
}

func SetTunInterface(tun TunInterface) {
	tunIf = tun
}

func (c *Client) CreatePinger() {
	c.pinger = NewPingerForClient(c)
}

func (c *Client) acquireSendBuffer(size int) []byte {
	select {
	case buf := <-c.sendBufferPool:
		if cap(buf) >= size {
			return buf[:size]
		}
	default:
	}
	return make([]byte, size)
}

func (c *Client) releaseSendBuffer(buf []byte) {
	select {
	case c.sendBufferPool <- buf[:0]:
	default:
	}
}

func (c *Client) acquireReadBuffer(size int) []byte {
	select {
	case buf := <-c.readBufferPool:
		if cap(buf) >= size {
			return buf[:size]
		}
	default:
	}
	return make([]byte, size)
}

func (c *Client) releaseReadBuffer(buf []byte) {
	if buf == nil {
		return
	}
	select {
	case c.readBufferPool <- buf[:0]:
	default:
	}
}

func (c *Client) GetSecrets() *crypt.Secrets {
	return c.secrets
}

func (c *Client) GetClientAddr() netip.AddrPort {
	return c.address
}

func (c *Client) GetTunAddrs() []utils.Cidr {
	return c.tunAddrs
}

func (c *Client) IsClosed() bool {
	return c.closed.Load()
}

func (c *Client) Done() <-chan struct{} {
	return c.sendLoopDone
}

func NewClient(address netip.AddrPort, t transport.Transport) *Client {
	logger := configs.GetLogger("clients")
	logger.Debug("AddClient", "address", address)
	client := Client{
		logger:         logger,
		address:        address,
		tunAddrs:       nil,
		t:              t,
		secrets:        nil,
		buf:            make([]byte, BUFSIZE),
		bufLock:        &sync.Mutex{},
		bufSize:        0,
		bufOffset:      0,
		seqIn:          1,
		seqOut:         &atomic.Uint32{},
		oooPackets:     0,
		reaskedPackets: make(map[uint16]int),
		sentBuffer:     utils.NewCircularBuffer(SENTBUFFERSIZE),
		sendQueue:      make(chan sendRequest, SENDQUEUESIZE),
		prioSendQueue:  make(chan sendRequest, SENDQUEUESIZE),
		sendLoopDone:   make(chan struct{}),
		sendBufferPool: make(chan []byte, SENTBUFFERSIZE),
		readBufferPool: make(chan []byte, 4),
		id:             "",
		pinger:         nil,
		ooopTimer:      nil,
	}
	client.state.Store(int32(Connected))
	client.bufSignal = sync.NewCond(client.bufLock)
	client.seqOut.Store(0)
	go client.runSendLoop()

	if len(clients) != 0 && FindClient(address) != nil {
		logger.Info("Client already exists", "address", address)
	} else {
		clientsLock.Lock()
		clients[address] = &client
		clientsLock.Unlock()
		logger.Debug("Client added", "address", address.String())
	}
	return &client
}

func (c *Client) AddTunAddressesToClient(cidrs []utils.Cidr) {
	c.tunAddrs = append(c.tunAddrs, cidrs...)
	for _, cidr := range cidrs {
		tunAddrsLock.Lock()
		tunAddrs[cidr.IP] = c
		tunAddrsLock.Unlock()
		c.logger.Debug("AddTunAddressesToClient", "address", c.address.String(), "tunAddr", cidr)
	}
}

func (c *Client) AddSecretsToClient(s *crypt.Secrets) {
	c.secrets = s
}

// Closes the client connection and removes it from the clients map
func removeClient(address netip.AddrPort) {
	client := FindClient(address)
	if client != nil {
		// Remvove all tun addresses
		for _, cidr := range client.tunAddrs {
			tunAddrsLock.Lock()
			delete(tunAddrs, cidr.IP)
			tunAddrsLock.Unlock()
			client.logger.Info("RemoveClient tunAddr", "tunAddr", cidr.String())
		}
		clientsLock.Lock()
		delete(clients, address)
		clientsLock.Unlock()
		client.logger.Info("RemoveClient", "address", address.String())
	}
}

func FindClient(address netip.AddrPort) *Client {
	clientsLock.RLock()
	defer clientsLock.RUnlock()
	if c, ok := clients[address]; ok {
		return c
	}
	return nil
}

func FindClientTunAddr(addr netip.Addr) *Client {
	tunAddrsLock.RLock()
	defer tunAddrsLock.RUnlock()
	if c, ok := tunAddrs[addr]; ok {
		return c
	}
	return nil
}

func (c *Client) GetClientState() State {
	return State(c.state.Load())
}

func (c *Client) SetClientState(state State) {
	c.state.Store(int32(state))
	c.logger.Debug("SetClientState", "address", c.address.String(), "state", state)
}

func (c *Client) SetClientID(id string) {
	c.id = id
	c.logger.Info("SetClientID", "address", c.address.String(), "id", id)
}

func (c *Client) saveMetrics(length int, isOutgoing bool) {
	if isOutgoing {
		c.outPkt.Add(1)
		c.outBytes.Add(int64(length))
	} else {
		c.inPkt.Add(1)
		c.inBytes.Add(int64(length))
	}
}

func (c *Client) saveErrorMetrics(isOOO bool) {
	if isOOO {
		c.oooPkts.Add(1)
	} else {
		c.errorPkts.Add(1)
	}
}

func GetClientsCount() int {
	clientsLock.RLock()
	defer clientsLock.RUnlock()

	if clients == nil {
		return 0
	} else {
		return len(clients)
	}
}

func SendShutdownRequest() {
	clientsLock.RLock()
	defer clientsLock.RUnlock()

	for _, c := range clients {
		c.logger.Info("Sending shutdown request to client", "address", c.address.String())
		var cmd Cmd
		if configs.GetConfig().IsServer {
			cmd = ShutdownRequest
		} else {
			cmd = ShutdownNotify
		}
		err := c.Write(nil, cmd|WithPadding)
		if err != nil {
			c.logger.Error("Error sending shutdown request", "address", c.address.String(), "error", err)
		}

	}
}

// Under lock. Advancing the offset avoids moving the unread tail for every frame.
func (c *Client) removeThePacketFromBuffer(n int) {
	c.bufOffset += n
	if c.bufOffset == c.bufSize {
		c.bufOffset = 0
		c.bufSize = 0
	}
}

func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		if c.pinger != nil {
			c.pinger.pingTimer.Stop()
			if c.pinger.pongTimeoutTimer != nil {
				c.pinger.pongTimeoutTimer.Stop()
			}
		}
		c.sendQueueLock.Lock()
		c.closed.Store(true)
		close(c.sendLoopDone)
		c.sendQueueLock.Unlock()
		c.bufLock.Lock()
		c.stopReaskTimerLocked()
		c.bufSignal.Broadcast()
		c.bufLock.Unlock()
		c.closeErr = c.t.CloseClient(c.address)
		removeClient(c.address)
	})
	return c.closeErr
}
