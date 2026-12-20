package clients

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"github.com/sem-hub/snake-net/internal/configs"
	"github.com/sem-hub/snake-net/internal/crypt"
	"github.com/sem-hub/snake-net/internal/network/transport"
	. "github.com/sem-hub/snake-net/internal/protocol/header"
)

type captureTransport struct {
	sent         []byte
	protocolName string
}

func (*captureTransport) Init(string, netip.AddrPort, netip.AddrPort, func(transport.Transport, netip.AddrPort)) error {
	return nil
}
func (t *captureTransport) Send(_ netip.AddrPort, message *transport.Message) error {
	t.sent = append([]byte(nil), (*message)...)
	return nil
}
func (*captureTransport) Receive(netip.AddrPort) (transport.Message, int, error) {
	return nil, 0, errors.New("not implemented")
}
func (*captureTransport) Release(transport.Message) {}
func (*captureTransport) Close() error              { return nil }
func (*captureTransport) CloseClient(netip.AddrPort) error {
	return nil
}
func (t *captureTransport) GetName() string {
	if t.protocolName != "" {
		return t.protocolName
	}
	return "capture"
}
func (*captureTransport) GetType() string      { return "stream" }
func (*captureTransport) WireProtocol() string { return "test" }
func (*captureTransport) IsEncrypted() bool    { return false }

func TestWriteSendsEncryptedPayloadAfterFraming(t *testing.T) {
	configs.GetConfigFile()
	secrets, err := crypt.NewSecrets("aes-cbc", "shared secret", "ed25519")
	if err != nil {
		t.Fatal(err)
	}
	networkTransport := &captureTransport{}
	client := NewClient(netip.MustParseAddrPort("127.0.0.1:54321"), networkTransport)
	client.AddSecretsToClient(secrets)
	t.Cleanup(func() { _ = client.Close() })

	plaintext := []byte("Hello client")
	if err := client.Write((*transport.Message)(&plaintext), NoneCmd); err != nil {
		t.Fatal(err)
	}

	header := make([]byte, HEADER)
	if err := secrets.EncryptDecryptNoIVInto(header, networkTransport.sent[:HEADER]); err != nil {
		t.Fatal(err)
	}
	size := int(binary.BigEndian.Uint16(header[:2]))
	if size != len(networkTransport.sent)-HEADER {
		t.Fatalf("header size %d, actual payload %d", size, len(networkTransport.sent)-HEADER)
	}

	decoded, err := secrets.DecryptAndVerify(networkTransport.sent[HEADER:], uint16(size), Cmd(header[4]))
	if err != nil {
		t.Fatal(err)
	}
	// CBC decryption changes the ciphertext in place, while the result must still
	// equal the original plaintext.
	if string(decoded) != string(plaintext) {
		t.Fatalf("decoded payload %q, want %q", decoded, plaintext)
	}
}

func TestUDPAesPayloadDoesNotExceedIPv4UDPDatagram(t *testing.T) {
	configs.GetConfigFile()
	secrets, err := crypt.NewSecrets("aes-cbc", "shared secret", "ed25519")
	if err != nil {
		t.Fatal(err)
	}
	networkTransport := &captureTransport{protocolName: "udp"}
	client := NewClient(netip.MustParseAddrPort("127.0.0.1:54322"), networkTransport)
	client.AddSecretsToClient(secrets)
	t.Cleanup(func() { _ = client.Close() })

	tunPayload := make(transport.Message, SafeTunMTU(1420, networkTransport, false, secrets))
	if err := client.Write(&tunPayload, NoneCmd); err != nil {
		t.Fatal(err)
	}
	if len(networkTransport.sent) > udpIPv4MaxPayload {
		t.Fatalf("wire datagram length %d exceeds safe IPv4 UDP payload %d", len(networkTransport.sent), udpIPv4MaxPayload)
	}
}
