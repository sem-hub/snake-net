package protocol

import (
	"context"
	"crypto/sha256"
	"errors"
	"math/rand"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/sem-hub/snake-net/internal/clients"
	"github.com/sem-hub/snake-net/internal/configs"
	"github.com/sem-hub/snake-net/internal/crypt"
	"github.com/sem-hub/snake-net/internal/network"
	"github.com/sem-hub/snake-net/internal/network/transport"
)

func CreateTransport(name string, secret string) transport.Transport {
	logger := configs.GetLogger("protocol")
	// Check if transport is available
	if !transport.IsTransportAvailable(name) {
		logger.Fatal("Transport " + name + " is not available. Available transports: " +
			strings.Join(transport.GetAvailableTransports(), ", "))
	}

	logger.Info("Using transport: " + strings.ToUpper(name))

	var err error
	var t transport.Transport
	// Create transport based on protocol
	if name == "kcp" {
		// KCP requires a key
		sum256 := sha256.Sum256([]byte(secret))
		kcpKey := sum256[:]
		t, err = transport.NewTransportByName(name, kcpKey)
	} else {
		t, err = transport.NewTransportByName(name)
	}

	if err != nil {
		logger.Fatal("Failed to create transport: " + err.Error())
	}

	return t
}

func Start(ctx context.Context) {
	cfg := configs.GetConfig()
	if cfg.IsServer || !cfg.Reconnect {
		resolveAndProcess(ctx)
		return
	}

	logger := configs.GetLogger("protocol")
	remoteAddr, transport := cfg.RemoteAddr, cfg.Transport
	tunAddrs, engine, signEngine := cfg.TunAddrs, cfg.Engine, cfg.SignEngine
	for ctx.Err() == nil {
		cfg.RemoteAddr, cfg.Transport = remoteAddr, transport
		cfg.TunAddrs, cfg.Engine, cfg.SignEngine = tunAddrs, engine, signEngine
		resolveAndProcess(ctx)
		if ctx.Err() != nil {
			return
		}
		logger.Info("Reconnecting after delay", "seconds", cfg.RetryDelay)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(cfg.RetryDelay) * time.Second):
		}
	}
}

func resolveAndProcess(ctx context.Context) {
	logger := configs.GetLogger("protocol")
	cfg := configs.GetConfig()
	logger.Debug("Crypto engine: " + cfg.Engine)
	logger.Debug("Signature engine: " + cfg.SignEngine)

	host := ""
	port := 0
	if cfg.IsServer {
		host = cfg.LocalAddr
		port = int(cfg.LocalPort)
		// If port is 0, we will choose a random port and open it in firewall.
		if port == 0 {
			port = rand.Intn(65535-1024) + 1024
			cfg.LocalPort = uint16(port)
			logger.Info("Using random port", "port", port)
		}
	} else {
		host = cfg.RemoteAddr
		port = int(cfg.RemotePort)
		if host == "" {
			logger.Fatal("Remote Address is mandatory for client")
		}
	}

	t := CreateTransport(cfg.Transport, cfg.Secret)
	if !cfg.IsServer {
		defer func() {
			if err := t.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				logger.Error("Transport close error", "error", err)
			}
		}()
	}

	if cfg.IsServer && !t.IsEncrypted() && (cfg.Engine == "") {
		logger.Fatal("Transport is not encrypted and no cipher/signature engine is specified.")
	}

	logger.Debug("URI", "Transport", cfg.Transport, "address", host, "port", port)

	if strings.HasPrefix((host), "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	// Check if we have plain IP or if we need to resolve
	ip := net.ParseIP(host)
	var ips []net.IP
	if ip == nil {
		logger.Debug("Start resolving", "host", host)
		var err error
		ips, err = net.LookupIP(host)
		if err != nil {
			if !cfg.IsServer && cfg.Reconnect {
				logger.Error("Error resolving host", "error", err)
				return
			}
			logger.Fatal("Error resolving host", "error", err)
		}
		logger.Info("Resolved", "host", host, "ips", ips)
	} else {
		ips = []net.IP{ip}
	}

	if cfg.IsServer {
		if cfg.Discovery {
			logger.Info("Starting ICMP listener for port requests")
			network.StartICMPListen(cfg.Secret)
		}

		lAddrPort := netip.AddrPortFrom(netip.MustParseAddr(cfg.LocalAddr).Unmap(), uint16(cfg.LocalPort))

		// Open Firewall port for incoming connections
		err := network.OpenFirewallPort(lAddrPort.Port(), t.WireProtocol())
		if err != nil {
			logger.Error("Error opening firewall port", "error", err)
			return
		}

		if lAddrPort.Addr().Is6() {
			cfg.LocalAddr = "[" + lAddrPort.Addr().String() + "]"
		}

		// Set up transport with callback for new clients
		err = t.Init("server", netip.AddrPort{}, lAddrPort, ProcessNewClient)
		if err != nil {
			logger.Error("Transport init error", "error", err)
			return
		}

		// Set up TUN interface
		logger.Info("TUN Addresses", "addrs", cfg.TunAddrs)

		tunMTU := cfg.TunMTU

		// Reserve wire-level overhead to avoid fragmenting UDP datagrams.
		if t.GetName() == "udp" || t.GetName() == "dtls" {
			var secrets *crypt.Secrets
			if t.GetName() == "udp" {
				engineName, signatureName := crypt.ResolveCryptoDefaults(cfg.Engine, cfg.SignEngine, t.IsEncrypted())
				var secretErr error
				secrets, secretErr = crypt.NewSecrets(engineName, cfg.Secret, signatureName)
				if secretErr != nil {
					logger.Fatal("Failed to calculate UDP TUN MTU", "error", secretErr)
				}
			}
			tunMTU = clients.SafeTunMTU(cfg.TunMTU, t, lAddrPort.Addr().Is6(), secrets)
		}
		if tunMTU != cfg.TunMTU {
			logger.Info("Adjusted TUN MTU for transport overhead", "configured", cfg.TunMTU, "effective", tunMTU)
		}
		tunIf, err := network.NewTUN(cfg.TunName, cfg.TunAddrs, tunMTU)
		if err != nil {
			logger.Fatal("Error creating tun interface", "error", err)
		}
		clients.SetTunInterface(tunIf)

		logger.Info("Start server", "addr", cfg.LocalAddr, "port", cfg.LocalPort)

		if cfg.Socks5Enabled {
			go func() {
				network.RunSOCKS5(ctx, cfg.TunAddrs, int(cfg.Socks5Port), cfg.Socks5Username, cfg.Socks5Password)
			}()
		}
		// Wait for context cancellation (Ctrl-C)
		<-ctx.Done()

		err = network.CloseFirewallPort(lAddrPort.Port(), t.WireProtocol())
		if err != nil {
			logger.Error("Error closing firewall port", "error", err)
		}
		// Clean up transport
		if t != nil {
			err := t.Close()
			if err != nil {
				logger.Error("Transport close error", "error", err)
			}
		}

	} else {
		// For client, we will traverse to each resolved server IP until we succeed.
		attempts := 0
		for tryNo := 0; tryNo < len(ips); tryNo++ {
			if ips[tryNo].To4() != nil {
				if cfg.PreferIPv6 && !cfg.PreferIPv4 {
					logger.Debug("Skipping IPv4 address due to prefer_ipv4=false", "ip", ips[tryNo].String())
					continue
				}
			} else {
				if cfg.PreferIPv4 && !cfg.PreferIPv6 {
					logger.Debug("Skipping IPv6 address due to prefer_ipv6=false", "ip", ips[tryNo].String())
					continue
				}
			}
			if cfg.Discovery {
				logger.Info("Asking port from server via ICMP", "peer", ips[tryNo].String())
				var portNo uint16
				var protocol string
				portNo, protocol = network.GetICMPPort(net.IPAddr{IP: ips[tryNo]}, cfg.Secret)
				if portNo == 0 {
					if cfg.Reconnect {
						logger.Error("Failed to get port from server via ICMP", "peer", ips[tryNo].String())
						if tryNo == len(ips)-1 {
							return
						}
						select {
						case <-ctx.Done():
							return
						case <-time.After(time.Duration(cfg.RetryDelay) * time.Second):
						}
						continue
					}
					logger.Fatal("Failed to get port from server via ICMP, will retry", "peer", ips[tryNo].String())
				}
				port = int(portNo)
				logger.Info("Got port from server", "port", port, "protocol", protocol)
				if protocol != cfg.Transport {
					logger.Info("Transport changed. Recreating transport with a new", "transport", protocol)
					cfg.Transport = protocol
					if err := t.Close(); err != nil {
						logger.Error("Transport close error", "error", err)
					}
					t = CreateTransport(cfg.Transport, cfg.Secret)
				}
			}
			if port == 0 && !cfg.Discovery {
				logger.Fatal("Port is not specified and discovery mode is not enabled, cannot connect to server")
			}

			rAddrPort := netip.AddrPortFrom(netip.MustParseAddr(ips[tryNo].String()).Unmap(), uint16(port))
			lAddrPort := netip.AddrPortFrom(netip.MustParseAddr(cfg.LocalAddr).Unmap(), uint16(cfg.LocalPort))

			if rAddrPort.Addr().Is6() {
				cfg.RemoteAddr = "[" + ips[tryNo].String() + "]"
			} else {
				cfg.RemoteAddr = ips[tryNo].String()
			}

			// Set up transport. No callback for client mode.
			err := t.Init("client", rAddrPort, lAddrPort, nil)
			if err != nil {
				logger.Error("Transport init error", "error", err)
				attempts++
				// MaxAttempts == 0 means infinite attempts.
				if cfg.Reconnect && attempts >= len(ips) {
					return
				}
				if !cfg.Reconnect && cfg.Attempts > 0 && attempts >= cfg.Attempts {
					logger.Info("Max attempts reached, give up")
					return
				}
				retryDelay := configs.GetConfig().RetryDelay
				logger.Info("Retrying in", "seconds", retryDelay)

				// Make retry delay interruptible so we can stop promptly on ctx cancellation
				select {
				case <-ctx.Done():
					logger.Info("Context cancelled during retry delay")
					return
				case <-time.After(time.Duration(retryDelay) * time.Second):
					// continue retrying
				}

				if err := t.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
					logger.Error("Transport close error", "error", err)
				}
				t = CreateTransport(cfg.Transport, cfg.Secret)
				if tryNo == len(ips)-1 {
					tryNo = -1
				}
				continue
			}

			logger.Debug("Connected to", "server", rAddrPort.String())

			// Run client in a goroutine so we can listen for context cancellation
			v := make(chan bool, 1)
			go func() {
				err := ProcessServer(ctx, t, rAddrPort)
				if err != nil {
					logger.Error("ProcessServer error", "error", err)
					v <- false
					return
				}
				v <- true
			}()

			// Wait for context cancellation (Ctrl-C) or normal exit
			select {
			case <-ctx.Done():
				logger.Info("Shutting down client due to context cancellation")
				if err := t.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
					logger.Error("Transport close error", "error", err)
				}
				<-v
			case b := <-v:
				if !b {
					logger.Info("ProcessServer exited with error")
					// Try again after delay
					attempts++
					if cfg.Reconnect && tryNo == len(ips)-1 {
						return
					}
					// MaxAttempts == 0 means infinite attempts
					if !cfg.Reconnect && cfg.Attempts > 0 && attempts >= cfg.Attempts {
						logger.Info("Max attempts reached, give up")
						return
					}
					retryDelay := configs.GetConfig().RetryDelay
					logger.Info("Retrying in", "seconds", retryDelay)
					select {
					case <-ctx.Done():
						return
					case <-time.After(time.Duration(retryDelay) * time.Second):
					}
					if err := t.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
						logger.Error("Transport close error", "error", err)
					}
					t = CreateTransport(cfg.Transport, cfg.Secret)
					if tryNo == len(ips)-1 {
						tryNo = -1
					}
					continue
				} else {
					logger.Info("ProcessServer exited normally")
				}
			}
			// If we are here, it means ProcessServer exited without error, we can exit the client.
			return
		}
	}
}
