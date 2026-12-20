package clients

import (
	"testing"

	"github.com/sem-hub/snake-net/internal/configs"
	"github.com/sem-hub/snake-net/internal/crypt"
)

func BenchmarkConsumeReceiveBuffer(b *testing.B) {
	client := Client{
		buf:       make([]byte, 1024*1024),
		bufSize:   1024 * 1024,
		bufOffset: 0,
	}
	b.ReportAllocs()
	for b.Loop() {
		client.bufSize += 1500
		if client.bufOffset == 0 && client.bufSize > len(client.buf) {
			client.bufSize = 1500
		}
		client.removeThePacketFromBuffer(1500)
	}
}

func BenchmarkReuseReceivePayload(b *testing.B) {
	client := Client{readBufferPool: make(chan []byte, 1)}
	buffer := client.acquireReadBuffer(1500)
	client.releaseReadBuffer(buffer)
	b.ReportAllocs()
	for b.Loop() {
		buffer = client.acquireReadBuffer(1500)
		client.releaseReadBuffer(buffer)
	}
}

func TestSafeTunMTUForUDP(t *testing.T) {
	configs.GetConfigFile()
	secrets, err := crypt.NewSecrets("aes-cbc", "secret", "ed25519")
	if err != nil {
		t.Fatal(err)
	}
	udp := &captureTransport{protocolName: "udp"}

	if got := SafeTunMTU(1420, udp, false, secrets); got != 1367 {
		t.Fatalf("IPv4 MTU = %d, want 1367", got)
	}
	if got := SafeTunMTU(1420, udp, true, secrets); got != 1127 {
		t.Fatalf("IPv6 MTU = %d, want 1127", got)
	}
	if got := SafeTunMTU(1200, udp, false, secrets); got != 1200 {
		t.Fatalf("configured MTU increased from 1200 to %d", got)
	}
}

func TestSafeTunMTUNonUDPUnchanged(t *testing.T) {
	configs.GetConfigFile()
	secrets, err := crypt.NewSecrets("aes-cbc", "secret", "ed25519")
	if err != nil {
		t.Fatal(err)
	}
	tcp := &captureTransport{protocolName: "tcp"}
	if got := SafeTunMTU(1420, tcp, false, secrets); got != 1420 {
		t.Fatalf("non-UDP MTU = %d, want 1420", got)
	}
}
