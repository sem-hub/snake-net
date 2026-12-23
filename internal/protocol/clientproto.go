// Package protocol implements the client-side protocol.
package protocol

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/sem-hub/snake-net/internal/clients"
	"github.com/sem-hub/snake-net/internal/configs"
	"github.com/sem-hub/snake-net/internal/crypt"

	"github.com/sem-hub/snake-net/internal/network"
	"github.com/sem-hub/snake-net/internal/network/transport"

	//lint:ignore ST1001 reason: it's safer to use . import here to avoid name conflicts
	. "github.com/sem-hub/snake-net/internal/protocol/header"
	"github.com/sem-hub/snake-net/internal/utils"
)

// Identification handles the client's identification handshake.
// Client sends string: "Hello <client-id> <tun-addr1> <tun-addr2>"
// If everything is OK server responds with: "Welcome <server-ip1> <server-ip2> [<client-ip1> <client-ip2>] <cipher-name> [<signature-name>]"
// Otherwise server responds with error message.
// If client wants to get IP addresses from server it does not add TUN addresses to the message.
func Identification(c *clients.Client) ([]utils.Cidr, []utils.Cidr, string, string, error) {
	logger := configs.GetLogger("protocol")
	cfg := configs.GetConfig()
	serverIPs := make([]utils.Cidr, 0)
	clientIPs := make([]utils.Cidr, 0)
	chipherName := ""
	signatureName := ""

	// Prepare Hello message. It contains client ID, TUN addresses (optional) and crypto engine info (optional).
	// If addresses and/or crypto engine info are missing, they will be get from the server.
	msg := []byte("Hello " + cfg.ClientID)
	for _, addr := range cfg.TunAddrs {
		logger.Debug("Adding TUN address to identification", "addr", addr)
		msg = append(msg, ' ')
		prefLen, _ := addr.Network.Mask.Size()
		msg = append(msg, []byte(addr.IP.Unmap().String()+"/"+strconv.Itoa(prefLen))...)
	}
	if cfg.Engine != "" {
		msg = append(msg, ' ')
		msg = append(msg, []byte(cfg.Engine)...)
	}
	if cfg.SignEngine != "" {
		msg = append(msg, ' ')
		msg = append(msg, []byte(cfg.SignEngine)...)
	}
	logger.Debug("Identification", "msg", string(msg))
	err := c.Write(&msg, WithPadding)
	if err != nil {
		return nil, nil, "", "", err
	}

	msg1, err := c.ReadBuf(HEADER)
	if err != nil {
		return nil, nil, "", "", err
	}
	// Process welcome message. It contains server TUN addresses, client TUN addresses and crypto engines info.
	str := strings.Fields(string(msg1))
	logger.Debug("ID", "msg", string(msg1))

	if len(str) == 0 {
		return nil, nil, "", "", errors.New("invalid welcome string")
	}
	if str[0] == "Welcome" {
		i := 1
		for _, addr := range str[i : i+2] {
			logger.Info("Server TUN IPs", "addr", addr)
			ip, network, err := net.ParseCIDR(addr)
			netIP, _ := netip.AddrFromSlice(ip)
			if err != nil {
				// XXX send not OK to server
				logger.Error("invalid IP from welcome string", "addr", addr)
				return nil, nil, "", "", errors.New("invalid IP from welcome string: " + addr)
			}
			serverIPs = append(serverIPs, utils.Cidr{IP: netIP.Unmap(), Network: network})
			i++
		}
		for _, addr := range str[i : i+2] {
			logger.Info("Client TUN IPs", "addr", addr)
			ip, network, err := net.ParseCIDR(addr)
			netIP, _ := netip.AddrFromSlice(ip)
			if err != nil {
				// XXX send not OK to server
				logger.Error("invalid IP from welcome string", "addr", addr)
				return nil, nil, "", "", errors.New("invalid IP from welcome string: " + addr)
			}
			clientIPs = append(clientIPs, utils.Cidr{IP: netIP.Unmap(), Network: network})
			i++
		}
		if len(str) > i {
			chipherName = str[i]
		}
		if len(str) > i+1 {
			signatureName = str[i+1]
		}
	} else {
		return nil, nil, "", "", errors.New("Identification " + string(msg1))
	}

	err = clients.SendOKMessage(c)
	if err != nil {
		return nil, nil, "", "", err
	}
	return serverIPs, clientIPs, chipherName, signatureName, nil
}

func ProcessServer(ctx context.Context, t transport.Transport, addr netip.AddrPort) error {
	logger := configs.GetLogger("protocol")
	cfg := configs.GetConfig()

	// Well, really it's server but we call it client here
	c := clients.NewClient(addr, t)
	defer func() {
		err := c.Close()
		if err != nil {
			logger.Error("Client close error", "error", err)
		}
	}()

	// Bootstrap secrets. They must be the same with client and server.
	defaultEngine, defaultSignature := crypt.ResolveCryptoDefaults("", "", t.IsEncrypted())
	s, err := crypt.NewSecrets(defaultEngine, cfg.Secret, defaultSignature)
	if err != nil {
		logger.Fatal("Failed to create secrets engine", "error", err)
	}
	c.AddSecretsToClient(s)

	c.CreatePinger()
	c.TransportReadLoop(addr)

	serverIPs, clientIPs, chipherName, signatureName, err := Identification(c)
	if err != nil {
		logger.Error("Identification Fails", "error", err)
		errClose := c.Close()
		if errClose != nil {
			logger.Error("Client close error", "error", errClose)
		}
		return errors.New("Identification failed: " + err.Error())
	}
	logger.Info("Server accepted connection", "cipher", chipherName, "signature", signatureName)

	c.AddTunAddressesToClient(serverIPs)
	cfg.TunAddrs = clientIPs
	cfg.Engine = chipherName
	cfg.SignEngine = signatureName
	// Recreate secrets with new cipher if needed
	if s.Engine != nil && s.Engine.GetName() != chipherName {
		sNew, err := crypt.NewSecrets(chipherName, cfg.Secret, signatureName)
		if err != nil {
			logger.Error("Failed to create secrets engine", "err", err)
			errClose := c.Close()
			if errClose != nil {
				logger.Error("Client close error", "error", errClose)
			}
			return errors.New("Failed to create secrets engine: " + err.Error())
		}
		logger.Info("Secrets engine changed", "old", s.Engine.GetName(), "new", sNew.Engine.GetName())
		c.AddSecretsToClient(sNew)
	}

	// If transport is encrypted, we must be sure that client has the same shared secret.
	if t.IsEncrypted() {
		// zero-knowledge proof of shared secret knowledge
		logger.Debug("Comparing secrets with the server")
		buf := s.SignatureEngine.Sign(s.GetSharedSecret())
		if err := c.Write(&buf, WithPadding); err != nil {
			logger.Error("Failed to write shared secret", "error", err)
			errClose := c.Close()
			if errClose != nil {
				logger.Error("Client close error", "error", errClose)
			}
			return errors.New("Failed to write shared secret: " + err.Error())
		}
		// Wait for OK from server
		err = clients.WaitForOKMessage(c)
		if err != nil {
			errClose := c.Close()
			if errClose != nil {
				logger.Error("Client close error", "error", errClose)
			}
			return err
		}
		logger.Debug("GOT OK from server, secrets match")
	} else {
		logger.Debug("Performing ECDH key exchange with the server")
		if err := c.ECDH(); err != nil {
			logger.Error("ECDH", "error", err)
			errClose := c.Close()
			if errClose != nil {
				logger.Error("Client close error", "error", errClose)
			}
			return errors.New("ECDH failed: " + err.Error())
		}

		err = clients.SendOKMessage(c)
		if err != nil {
			errClose := c.Close()
			if errClose != nil {
				logger.Error("Client close error", "error", errClose)
			}
			return err
		}
	}

	// Now we are authenticated and can start processing data
	c.SetClientState(clients.Authenticated)

	// Set up TUN interface
	logger.Debug("TUN Addresses", "addrs", cfg.TunAddrs)

	tunMTU := clients.SafeTunMTU(cfg.TunMTU, t, addr.Addr().Is6(), c.GetSecrets())
	if tunMTU != cfg.TunMTU {
		logger.Info("Adjusted TUN MTU for transport overhead", "configured", cfg.TunMTU, "effective", tunMTU)
	}
	tunIf, err := network.NewTUN(cfg.TunName, cfg.TunAddrs, tunMTU)
	if err != nil {
		logger.Error("Error creating tun interface", "error", err)
		return errors.New("Error creating tun interface: " + err.Error())
	}
	clients.SetTunInterface(tunIf)

	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if cfg.Socks5Enabled {
		socksDone := make(chan struct{})
		go func() {
			defer close(socksDone)
			network.RunSOCKS5(sessionCtx, cfg.TunAddrs, int(cfg.Socks5Port), cfg.Socks5Username, cfg.Socks5Password)
		}()
		defer func() {
			cancel()
			<-socksDone
		}()
	}

	tunClosed := make(chan struct{})
	go func() {
		select {
		case <-c.Done():
		case <-sessionCtx.Done():
		}
		tunIf.Close()
		close(tunClosed)
	}()
	defer func() {
		cancel()
		<-tunClosed
	}()

	c.SetClientState(clients.Ready)

	networkDone := c.ProcessNetworkDataLoop("client")
	defer func() {
		err := c.Close()
		if err != nil {
			logger.Error("Client close error", "error", err)
		}
		<-networkDone
	}()
	logger.Info("client started for", "server", addr.String())
	network.ProcessTun()
	logger.Debug("client finished")
	return nil
}
