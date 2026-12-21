package clients

import (
	"net/netip"
	"sync"

	"github.com/sem-hub/snake-net/internal/configs"

	//lint:ignore ST1001 reason: it's safer to use . import here to avoid name conflicts
	. "github.com/sem-hub/snake-net/internal/protocol/header"
)

var routeClientPool = make(chan []*Client, 16)
var routeLoggerOnce sync.Once
var routeLogger *configs.ColorLogger

func getRouteLogger() *configs.ColorLogger {
	routeLoggerOnce.Do(func() {
		routeLogger = configs.GetLogger("route")
	})
	return routeLogger
}

func getDstIP(packet []byte) (netip.Addr, bool) {
	if len(packet) < 1 {
		return netip.Addr{}, false
	}
	version := packet[0] >> 4 // First 4 bits
	if version == 4 {
		if len(packet) < 20 {
			return netip.Addr{}, false
		}
		// IPv4: destination address is at bytes 16-19 (inclusive)
		return netip.AddrFromSlice(packet[16:20])
	}
	if version == 6 {
		if len(packet) < 40 {
			return netip.Addr{}, false
		}
		// IPv6: destination address is at bytes 24-39 (inclusive)
		return netip.AddrFromSlice(packet[24:40])
	}
	return netip.Addr{}, false
}

func sendDataToClient(c *Client, data []byte) {
	if c != nil && c.GetClientState() == Ready {
		if err := c.EnqueueData(&data); err != nil {
			c.logger.Error("Route enqueue", "error", err)
		}
	}
}

// Route calls from two places:
// 1. From TUN read loop - when we read data from TUN, we need to route it to the correct client (sourceClient is empty)
// 2. From network read loop - when we read data from network, we need to route it to the correct client (server mode)
// Returns true if the data was routed to a specific client, false if it should be written to TUN
func Route(sourceClient netip.AddrPort, data []byte) bool {
	logger := getRouteLogger()

	address, ok := getDstIP(data)
	if !ok {
		logger.Error("Route: no destination IP found. Ignore.")
		return false
	}
	if logger.DebugEnabled() {
		logger.Debug("Route", "address", address, "data_len", len(data))
	}
	tunAddrsLock.RLock()
	cl, found := tunAddrs[address]
	tunAddrsLock.RUnlock()

	if logger.DebugEnabled() {
		logger.Debug("Route", "found", found)
	}
	if found {
		sendDataToClient(cl, data)
	} else {
		for _, cidr := range configs.GetConfig().TunAddrs {
			if cidr.IP == address {
				// It's packet for us. Send it into tun
				if logger.DebugEnabled() {
					logger.Debug("Route: packet for us. Write into TUN", "address", address)
				}
				return false
			}
		}

		if logger.DebugEnabled() {
			logger.Debug("Route: no matching client found. Send to all clients")
		}
		var addrs []*Client
		select {
		case addrs = <-routeClientPool:
		default:
			addrs = make([]*Client, 0, 4)
		}
		clientsLock.RLock()
		for _, c := range clients {
			addrs = append(addrs, c)
		}
		clientsLock.RUnlock()

		// Send to all except client we got the packet
		for _, c := range addrs {
			if c.address != sourceClient {
				sendDataToClient(c, data)
			}
		}
		clear(addrs)
		select {
		case routeClientPool <- addrs[:0]:
		default:
		}
	}
	return found
}

// ProcessNetworkDataLoop continuously reads data from the network and writes it to the TUN interface.
func (c *Client) ProcessNetworkDataLoop(mode string) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if c != nil && !c.IsClosed() {
				buf, err := c.ReadDataBuf(HEADER)
				if err != nil {
					c.logger.Error("Error reading from net buffer", "error", err)
					// Check if the client closed
					if c.IsClosed() {
						break
					}
					// Ignore bad packet
					continue
				}
				if c.logger.DebugEnabled() {
					c.logger.Debug("NetLoop: Read from net", "len", len(buf), "mode", mode)
				}

				// send to all clients except the sender
				if mode == "server" {
					if Route(c.address, buf) {
						c.releaseReadBuffer(buf)
						continue
					}
					// if no client found, write into local tun interface channel.
				}
				// write into local tun interface channel.
				if tunIf != nil {
					err := tunIf.WriteTun(buf)
					if err != nil {
						c.logger.Error("NetLoop: Error writing to TUN", "error", err)
					}
				} else {
					if c.logger.DebugEnabled() {
						c.logger.Debug("NetLoop: ignore packet. Did not initialized yet")
					}
				}
				c.releaseReadBuffer(buf)
			} else {
				break
			}
		}
	}()
	return done
}
