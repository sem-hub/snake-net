// Package utils provides utility functions and types for network operations, including CIDR handling.
package utils

import (
	"net"
	"net/netip"
	"strconv"
)

type Cidr struct {
	IP      netip.Addr
	Network *net.IPNet
}

func (c Cidr) Contains(addr netip.Addr) bool {
	return c.Network.Contains(addr.AsSlice())
}

func (c Cidr) String() string {
	str := c.IP.String() + "/"
	prefixSize, _ := c.Network.Mask.Size()
	str += strconv.Itoa(prefixSize)
	return str
}

func MakeAddrPort(ip netip.Addr, port uint16) netip.AddrPort {
	return netip.AddrPortFrom(ip, port)
}

func NextIP(ip net.IP) net.IP {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return nil
	}

	next := addr.Unmap().Next()
	if !next.IsValid() {
		return nil // Overflow
	}

	return net.IP(next.AsSlice())
}
