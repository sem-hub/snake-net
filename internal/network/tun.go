// Package network provides network-related utilities, including TUN interface management.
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

// ProcessTun reads from TUN and passes to client(s)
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

func (iface *TunInterface) ReadTun() ([]byte, error) {
	logger := iface.logger
	if iface.readIndex < len(iface.readBuffs) {
		buf := iface.readBuffs[iface.readIndex]
		iface.readBuffs[iface.readIndex] = nil
		iface.readIndex++
		if iface.readIndex == len(iface.readBuffs) {
			iface.readBuffs = iface.readBuffs[:0]
			iface.readIndex = 0
		}
		if logger.DebugEnabled() {
			logger.Debug("TUN: Read from tun (from buffer)", "len", len(buf))
		}
		return buf, nil
	}

	batchSize := len(iface.readSizes)
	bufs := iface.readBatch
	for i := range batchSize {
		bufs[i] = iface.acquireBuffer()
		iface.readSizes[i] = iface.mtu
	}

	var count int
	var err error

	if count, err = iface.tunDev.Read(bufs, iface.readSizes, 0); err != nil {
		for i := range batchSize {
			iface.releaseBuffer(bufs[i])
		}
		return nil, err
	}
	for i := count; i < batchSize; i++ {
		iface.releaseBuffer(bufs[i])
	}
	if count == 0 {
		return nil, errors.New("TUN read returned no packets")
	}
	if count > 1 {
		if logger.DebugEnabled() {
			logger.Debug("TUN: Read multiple buffers", "count", count)
		}
		for i := 1; i < count; i++ {
			iface.readBuffs = append(iface.readBuffs, bufs[i][:iface.readSizes[i]])
		}
	}
	buf := bufs[0][:iface.readSizes[0]]
	if logger.DebugEnabled() {
		logger.Debug("TUN: Read from tun", "count", count, "sizes", iface.readSizes[0])
	}
	return buf, nil
}

func (iface *TunInterface) ReleaseTunBuffer(buf []byte) {
	iface.releaseBuffer(buf)
}

func (iface *TunInterface) acquireBuffer() []byte {
	select {
	case buf := <-iface.bufPool:
		return buf[:cap(buf)]
	default:
		return make([]byte, iface.mtu+100)
	}
}

func (iface *TunInterface) releaseBuffer(buf []byte) {
	select {
	case iface.bufPool <- buf[:cap(buf)]:
	default:
	}
}

func (iface *TunInterface) WriteTun(buf []byte) error {
	logger := iface.logger
	if iface == nil {
		log.Println("WriteTun: did not initialized yet")
		return errors.New("did not initialized")
	}
	offset := 0
	if runtime.GOOS == "linux" {
		offset = 16
	}
	packet := iface.acquireBuffer()
	required := len(buf) + offset
	if cap(packet) < required {
		packet = make([]byte, required)
	} else {
		packet = packet[:required]
	}
	copy(packet[offset:], buf)
	bufs := [1][]byte{packet}
	defer iface.releaseBuffer(packet)
	if logger.DebugEnabled() {
		logger.Debug("TUN: Write into tun", "len", len(buf))
	}
	if _, err := iface.tunDev.Write(bufs[:], offset); err != nil {
		return err
	}
	return nil
}

func (iface *TunInterface) Close() {
	logger := configs.GetLogger("tun")
	logger.Info("TUN Interface Close")
	if iface.closed.Swap(true) {
		return
	}
	// Try to close underlying tun device to unblock Read
	if iface.tunDev != nil {
		err := iface.tunDev.Close()
		if err != nil {
			logger.Error("Close tun device", "error", err)
		}
	}
}
