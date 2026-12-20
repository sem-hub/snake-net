package network

import (
	"errors"
	"log"
	"net/netip"
	"runtime"
	"sync/atomic"

	"github.com/sem-hub/snake-net/internal/clients"
	"github.com/sem-hub/snake-net/internal/configs"
	"github.com/sem-hub/snake-net/internal/interfaces"
	"github.com/sem-hub/snake-net/internal/utils"
	"golang.zx2c4.com/wireguard/tun"
)

const DefaultMTU = 1500

type TunInterface struct {
	interfaces.TunInterface

	tunDev    tun.Device
	logger    *configs.ColorLogger
	name      string
	cidrs     []utils.Cidr
	mtu       int
	readBuffs [][]byte
	readIndex int
	readBatch [][]byte
	readSizes []int
	bufPool   chan []byte
	closed    atomic.Bool
}

var tunIf *TunInterface = nil

func NewTUN(name string, cidrs []utils.Cidr, mtu int) (interfaces.TunInterface, error) {
	logger := configs.GetLogger("tun")

	if mtu == 0 {
		mtu = DefaultMTU
	}

	iface := TunInterface{
		tunDev:    nil,
		logger:    logger,
		name:      name,
		cidrs:     make([]utils.Cidr, 0),
		mtu:       mtu,
		readBuffs: make([][]byte, 0, 64),
	}

	var err error
	iface.cidrs = append(iface.cidrs, cidrs...)

	iface.tunDev, err = tun.CreateTUN(name, mtu)
	if err != nil {
		logger.Fatal("Create TUN device", "error", err)
	}
	batchSize := iface.tunDev.BatchSize()
	if batchSize < 1 {
		batchSize = 1
	}
	iface.readBuffs = make([][]byte, 0, batchSize)
	iface.readBatch = make([][]byte, batchSize)
	iface.readSizes = make([]int, batchSize)
	iface.bufPool = make(chan []byte, batchSize*2)

	iface.name, err = iface.tunDev.Name()
	if err != nil {
		logger.Fatal("Get tun name", "error", err)
	}
	logger.Info("Interface", "name", iface.name, "mtu", iface.mtu)
	if err := iface.setUpInterface(); err != nil {
		logger.Error("Set up interface", "err", err)
		if closeErr := iface.tunDev.Close(); closeErr != nil {
			logger.Error("Close tun device", "error", closeErr)
		}
		return nil, err
	}

	tunIf = &iface
	return &iface, nil
}

// Read from TUN and pass to client(s)
// It blocks main thread. Exit here, exit main.
func ProcessTun() {
	if tunIf == nil {
		log.Fatal("TUN interface not initialized")
	}
	logger := tunIf.logger
	for {
		buf, err := tunIf.ReadTun()
		if err != nil {
			if !tunIf.closed.Load() {
				logger.Error("ReadTun", "error", err)
			}
			break
		}
		if logger.DebugEnabled() {
			logger.Debug("TUN: Read from tun", "len", len(buf))
		}
		// send to all clients except the sender
		clients.Route(netip.AddrPort{}, buf)
		tunIf.ReleaseTunBuffer(buf)
	}
}

func (tunIf *TunInterface) ReadTun() ([]byte, error) {
	logger := tunIf.logger
	if tunIf.readIndex < len(tunIf.readBuffs) {
		buf := tunIf.readBuffs[tunIf.readIndex]
		tunIf.readBuffs[tunIf.readIndex] = nil
		tunIf.readIndex++
		if tunIf.readIndex == len(tunIf.readBuffs) {
			tunIf.readBuffs = tunIf.readBuffs[:0]
			tunIf.readIndex = 0
		}
		if logger.DebugEnabled() {
			logger.Debug("TUN: Read from tun (from buffer)", "len", len(buf))
		}
		return buf, nil
	}

	batchSize := len(tunIf.readSizes)
	bufs := tunIf.readBatch
	for i := range batchSize {
		bufs[i] = tunIf.acquireBuffer()
		tunIf.readSizes[i] = tunIf.mtu
	}

	var count int
	var err error

	if count, err = tunIf.tunDev.Read(bufs, tunIf.readSizes, 0); err != nil {
		for i := range batchSize {
			tunIf.releaseBuffer(bufs[i])
		}
		return nil, err
	}
	for i := count; i < batchSize; i++ {
		tunIf.releaseBuffer(bufs[i])
	}
	if count == 0 {
		return nil, errors.New("TUN read returned no packets")
	}
	if count > 1 {
		if logger.DebugEnabled() {
			logger.Debug("TUN: Read multiple buffers", "count", count)
		}
		for i := 1; i < count; i++ {
			tunIf.readBuffs = append(tunIf.readBuffs, bufs[i][:tunIf.readSizes[i]])
		}
	}
	buf := bufs[0][:tunIf.readSizes[0]]
	if logger.DebugEnabled() {
		logger.Debug("TUN: Read from tun", "count", count, "sizes", tunIf.readSizes[0])
	}
	return buf, nil
}

func (tunIf *TunInterface) ReleaseTunBuffer(buf []byte) {
	tunIf.releaseBuffer(buf)
}

func (tunIf *TunInterface) acquireBuffer() []byte {
	select {
	case buf := <-tunIf.bufPool:
		return buf[:cap(buf)]
	default:
		return make([]byte, tunIf.mtu+100)
	}
}

func (tunIf *TunInterface) releaseBuffer(buf []byte) {
	select {
	case tunIf.bufPool <- buf[:cap(buf)]:
	default:
	}
}

func (tunIf *TunInterface) WriteTun(buf []byte) error {
	logger := tunIf.logger
	if tunIf == nil {
		log.Println("WriteTun: did not initialized yet")
		return errors.New("did not initialized")
	}
	offset := 0
	if runtime.GOOS == "linux" {
		offset = 16
	}
	packet := tunIf.acquireBuffer()
	required := len(buf) + offset
	if cap(packet) < required {
		packet = make([]byte, required)
	} else {
		packet = packet[:required]
	}
	copy(packet[offset:], buf)
	bufs := [1][]byte{packet}
	defer tunIf.releaseBuffer(packet)
	if logger.DebugEnabled() {
		logger.Debug("TUN: Write into tun", "len", len(buf))
	}
	if _, err := tunIf.tunDev.Write(bufs[:], offset); err != nil {
		return err
	}
	return nil
}

func (tunIf *TunInterface) Close() {
	logger := configs.GetLogger("tun")
	logger.Info("TUN Interface Close")
	if tunIf.closed.Swap(true) {
		return
	}
	// Try to close underlying tun device to unblock Read
	if tunIf.tunDev != nil {
		err := tunIf.tunDev.Close()
		if err != nil {
			logger.Error("Close tun device", "error", err)
		}
	}
}
