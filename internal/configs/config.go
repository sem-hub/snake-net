// Package configs contains the configuration structures and runtime configuration for snake-net.
package configs

import (
	"net"
	"net/netip"

	"github.com/sem-hub/snake-net/internal/utils"
)

// ConfigFile represents the structure of the configuration file
type ConfigFile struct {
	Main   *Main   `toml:"main"`
	TLS    *TLS    `toml:"tls"`
	Tun    *Tun    `toml:"tun"`
	Socks5 *Socks5 `toml:"socks5"`
	Log    *Log    `toml:"log"`
	Crypt  *Crypt  `toml:"crypt"`
}

type Main struct {
	IsServer   bool   `toml:"server"`
	DefaultLog string `toml:"default_log"`
	Secret     string `toml:"secret"`
	Transport  string `toml:"transport"`
	Protocol   string `toml:"protocol"`
	APIPort    int    `toml:"api_port"`
	RemoteAddr string `toml:"remote_addr"`
	RemotePort uint16 `toml:"remote_port"`
	LocalAddr  string `toml:"local_addr"`
	LocalPort  uint16 `toml:"local_port"`
	ClientID   string `toml:"id"`
	RetryDelay int    `toml:"retry_delay"`
	Attempts   int    `toml:"attempts"`
	Reconnect  bool   `toml:"reconnect"`
	PreferIPv6 bool   `toml:"prefer_ipv6"`
	PreferIPv4 bool   `toml:"prefer_ipv4"`
	Discovery  bool   `toml:"discovery"`
}

type Crypt struct {
	Engine     string `toml:"engine"`
	SignEngine string `toml:"sign_engine"`
}

type TLS struct {
	CertFile    string `toml:"cert_file"`
	KeyFile     string `toml:"priv_key_file"`
	CAFile      string `toml:"ca_file"` // not implemented yet
	Fingerprint string `toml:"fingerprint"`
}

type Tun struct {
	Name       string   `toml:"name"`
	MTU        int      `toml:"mtu"`
	TunAddrStr []string `toml:"tun_addr"`
}

type Socks5 struct {
	Enabled  bool   `toml:"enabled"`
	Port     int    `toml:"port"`
	Username string `toml:"username"`
	Password string `toml:"password"`
}

type Log struct {
	File      string `toml:"file"`
	NoColor   bool   `toml:"nocolor"`
	Main      string `toml:"main"`
	Protocol  string `toml:"protocol"` // Obsolated. Panic if used
	Network   string `toml:"network"`
	Crypt     string `toml:"crypt"`
	Clients   string `toml:"clients"`
	Tun       string `toml:"tun"`
	Route     string `toml:"route"`
	Transport string `toml:"transport"`
	Socks5    string `toml:"socks5"`
	ICMP      string `toml:"icmp"`
	Firewall  string `toml:"firewall"`
}

// RuntimeConfig holds the runtime configuration after parsing the config file, applying defaults, and command-line overrides
type RuntimeConfig struct {
	IsServer       bool
	DefaultLog     string
	Transport      string
	APIPort        int
	RemoteAddr     string
	RemotePort     uint16
	LocalAddr      string
	LocalPort      uint16
	TunAddrs       []utils.Cidr
	TunMTU         int
	TunName        string
	ClientID       string
	Secret         string
	CertFile       string
	KeyFile        string
	CAFile         string
	Fingerprint    string
	Engine         string
	Attempts       int
	RetryDelay     int
	Reconnect      bool
	SignEngine     string
	Socks5Enabled  bool
	Socks5Port     uint16
	Socks5Username string
	Socks5Password string
	PreferIPv6     bool
	PreferIPv4     bool
	Discovery      bool
}

var (
	config     *RuntimeConfig = nil
	configFile *ConfigFile    = nil
)

func GetConfigFile() *ConfigFile {
	if configFile == nil {
		configFile = &ConfigFile{}
		configFile.Main = &Main{}
		configFile.Tun = &Tun{}
		configFile.Log = &Log{}
		configFile.Crypt = &Crypt{}
		configFile.TLS = &TLS{}
		configFile.Socks5 = &Socks5{}
	}
	return configFile
}

func GetConfig() *RuntimeConfig {
	if config == nil {
		config = &RuntimeConfig{
			IsServer:       configFile.Main.IsServer,
			DefaultLog:     configFile.Main.DefaultLog,
			Transport:      configFile.Main.Transport,
			APIPort:        configFile.Main.APIPort,
			RemoteAddr:     configFile.Main.RemoteAddr,
			RemotePort:     configFile.Main.RemotePort,
			LocalAddr:      configFile.Main.LocalAddr,
			LocalPort:      configFile.Main.LocalPort,
			TunAddrs:       []utils.Cidr{},
			TunMTU:         configFile.Tun.MTU,
			TunName:        configFile.Tun.Name,
			ClientID:       configFile.Main.ClientID,
			Secret:         configFile.Main.Secret,
			Engine:         configFile.Crypt.Engine,
			Attempts:       configFile.Main.Attempts,
			RetryDelay:     configFile.Main.RetryDelay,
			Reconnect:      configFile.Main.Reconnect,
			SignEngine:     configFile.Crypt.SignEngine,
			Socks5Enabled:  configFile.Socks5.Enabled,
			Socks5Port:     uint16(configFile.Socks5.Port),
			Socks5Username: configFile.Socks5.Username,
			Socks5Password: configFile.Socks5.Password,
			CertFile:       configFile.TLS.CertFile,
			KeyFile:        configFile.TLS.KeyFile,
			CAFile:         configFile.TLS.CAFile,
			Fingerprint:    configFile.TLS.Fingerprint,
			PreferIPv6:     configFile.Main.PreferIPv6,
			PreferIPv4:     configFile.Main.PreferIPv4,
			Discovery:      configFile.Main.Discovery,
		}
		if len(configFile.Tun.TunAddrStr) > 0 {
			for _, addr := range configFile.Tun.TunAddrStr {
				ip, network, _ := net.ParseCIDR(addr)
				netIP, _ := netip.AddrFromSlice(ip)
				config.TunAddrs = append(config.TunAddrs,
					utils.Cidr{
						IP:      netIP.Unmap(),
						Network: network,
					})
			}
		}
	}
	return config
}
