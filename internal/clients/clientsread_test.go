package clients

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net/netip"
	"testing"

	"github.com/sem-hub/snake-net/internal/configs"
	"github.com/sem-hub/snake-net/internal/crypt"

	//lint:ignore ST1001 reason: test packets use protocol constants directly
	. "github.com/sem-hub/snake-net/internal/protocol/header"
)

type encryptedCaptureTransport struct {
	captureTransport
}

func (*encryptedCaptureTransport) IsEncrypted() bool { return true }

func makeRawPacket(seq uint16, payload string) []byte {
	packet := make([]byte, HEADER+len(payload))
	binary.BigEndian.PutUint16(packet[0:2], uint16(len(payload)))
	binary.BigEndian.PutUint16(packet[2:4], seq)
	packet[4] = byte(NoEncryption | NoSignature)
	binary.BigEndian.PutUint32(packet[5:9], crc32.ChecksumIEEE(packet[:5]))
	copy(packet[HEADER:], payload)
	return packet
}

func makeRawCommandPacket(seq uint16, command Cmd, payload []byte) []byte {
	packet := make([]byte, HEADER+len(payload))
	binary.BigEndian.PutUint16(packet[0:2], uint16(len(payload)))
	binary.BigEndian.PutUint16(packet[2:4], seq)
	packet[4] = byte(command | NoEncryption | NoSignature)
	binary.BigEndian.PutUint32(packet[5:9], crc32.ChecksumIEEE(packet[:5]))
	copy(packet[HEADER:], payload)
	return packet
}

func TestReadBufHandlesPacketNotFoundOutOfOrder(t *testing.T) {
	configs.GetConfigFile()
	secrets, err := crypt.NewSecrets("aes-cbc", "secret", "ed25519")
	if err != nil {
		t.Fatal(err)
	}

	networkTransport := &encryptedCaptureTransport{}
	client := NewClient(netip.MustParseAddrPort("127.0.0.1:54324"), networkTransport)
	client.AddSecretsToClient(secrets)
	t.Cleanup(func() { _ = client.Close() })

	future := makeRawPacket(2, "second")
	packetNotFoundPayload := crypt.Pad(resendCommandPayload(1, 2))
	packetNotFound := makeRawCommandPacket(3, PacketNotFound|WithPadding, packetNotFoundPayload)
	frames := append(future, packetNotFound...)
	copy(client.buf, frames)
	client.bufSize = len(frames)

	got, err := client.ReadBuf(HEADER)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "second" {
		t.Fatalf("ReadBuf returned %q, want %q", got, "second")
	}
	if client.seqIn != 3 {
		t.Fatalf("next sequence = %d, want 3", client.seqIn)
	}
	if len(client.oooBuffer) != 0 {
		t.Fatalf("out-of-order buffer still contains %d packets", len(client.oooBuffer))
	}
	if client.ooopTimer != nil {
		t.Fatal("out-of-order timer was not stopped")
	}
	if _, ok := client.reaskedPackets[1]; ok {
		t.Fatal("reask count for skipped packet was not removed")
	}
}

func TestAskForResendSendsPacketNotFound(t *testing.T) {
	configs.GetConfigFile()
	secrets, err := crypt.NewSecrets("aes-cbc", "shared secret", "ed25519")
	if err != nil {
		t.Fatal(err)
	}

	networkTransport := &captureTransport{}
	client := NewClient(netip.MustParseAddrPort("127.0.0.1:54325"), networkTransport)
	client.AddSecretsToClient(secrets)
	t.Cleanup(func() { _ = client.Close() })

	command := Cmd(AskForResend | WithPadding)
	payload, err := secrets.SignAndEncrypt(crypt.Pad(resendCommandPayload(42, 45)), command)
	if err != nil {
		t.Fatal(err)
	}

	client.bufLock.Lock()
	_, err = client.processCommand(command, payload, uint16(len(payload)), 10, false)
	if !errors.Is(err, errReadBufContinue) {
		t.Fatalf("processCommand error = %v, want %v", err, errReadBufContinue)
	}

	header := make([]byte, HEADER)
	if err := secrets.EncryptDecryptNoIVInto(header, networkTransport.sent[:HEADER]); err != nil {
		t.Fatal(err)
	}
	if got := Cmd(header[4]) & CmdMask; got != PacketNotFound {
		t.Fatalf("response command = %v, want PacketNotFound", got)
	}
	size := binary.BigEndian.Uint16(header[0:2])
	decoded, err := secrets.DecryptAndVerify(networkTransport.sent[HEADER:], size, Cmd(header[4]))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err = crypt.UnPad(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded) != 4 {
		t.Fatalf("response payload length = %d, want 4", len(decoded))
	}
	if got := binary.BigEndian.Uint16(decoded[0:2]); got != 42 {
		t.Fatalf("response seq = %d, want 42", got)
	}
	if got := binary.BigEndian.Uint16(decoded[2:4]); got != 45 {
		t.Fatalf("response observed seq = %d, want 45", got)
	}
}

func TestReadBufRestoresOutOfOrderPackets(t *testing.T) {
	configs.GetConfigFile()
	secrets, err := crypt.NewSecrets("aes-cbc", "secret", "ed25519")
	if err != nil {
		t.Fatal(err)
	}

	networkTransport := &encryptedCaptureTransport{}
	client := NewClient(netip.MustParseAddrPort("127.0.0.1:54322"), networkTransport)
	client.AddSecretsToClient(secrets)
	t.Cleanup(func() { _ = client.Close() })

	frames := append(makeRawPacket(2, "second"), makeRawPacket(1, "first")...)
	frames = append(frames, makeRawPacket(3, "third")...)
	copy(client.buf, frames)
	client.bufSize = len(frames)

	for i, want := range []string{"first", "second", "third"} {
		got, err := client.ReadBuf(HEADER)
		if err != nil {
			t.Fatalf("ReadBuf %d: %v", i, err)
		}
		if string(got) != want {
			t.Fatalf("ReadBuf %d = %q, want %q", i, got, want)
		}
	}

	if len(client.oooBuffer) != 0 {
		t.Fatalf("out-of-order buffer still contains %d packets", len(client.oooBuffer))
	}
	if client.bufOffset != 0 || client.bufSize != 0 {
		t.Fatalf("receive buffer not empty: offset=%d size=%d", client.bufOffset, client.bufSize)
	}
}

func TestBadHeaderPreservesOutOfOrderPackets(t *testing.T) {
	configs.GetConfigFile()
	secrets, err := crypt.NewSecrets("aes-cbc", "secret", "ed25519")
	if err != nil {
		t.Fatal(err)
	}

	networkTransport := &encryptedCaptureTransport{}
	client := NewClient(netip.MustParseAddrPort("127.0.0.1:54323"), networkTransport)
	client.AddSecretsToClient(secrets)
	t.Cleanup(func() { _ = client.Close() })

	future := makeRawPacket(2, "second")
	corrupt := makeRawPacket(1, "first")
	corrupt[5] ^= 0xff
	frames := append(future, corrupt...)
	copy(client.buf, frames)
	client.bufSize = len(frames)

	if _, err := client.ReadBuf(HEADER); err == nil {
		t.Fatal("ReadBuf accepted a corrupt header")
	}
	if _, ok := client.oooBuffer[2]; !ok {
		t.Fatal("corrupt header removed the saved packet with sequence 2")
	}
	if client.bufOffset != 0 || client.bufSize != 0 {
		t.Fatalf("corrupt receive buffer not cleared: offset=%d size=%d", client.bufOffset, client.bufSize)
	}

	first := makeRawPacket(1, "first")
	copy(client.buf, first)
	client.bufSize = len(first)

	for i, want := range []string{"first", "second"} {
		got, err := client.ReadBuf(HEADER)
		if err != nil {
			t.Fatalf("ReadBuf %d after repair: %v", i, err)
		}
		if string(got) != want {
			t.Fatalf("ReadBuf %d after repair = %q, want %q", i, got, want)
		}
	}
}

func TestSequenceAheadAcrossWrap(t *testing.T) {
	if !isSequenceAhead(1, 65535) {
		t.Fatal("sequence 1 should be ahead of 65535")
	}
	if isSequenceAhead(65535, 1) {
		t.Fatal("sequence 65535 should not be ahead of 1")
	}
}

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
