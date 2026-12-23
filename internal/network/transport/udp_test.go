package transport

import (
	"testing"

	"github.com/sem-hub/snake-net/internal/configs"
)

func TestUdpPacketQueueReusesStorageAndOrder(t *testing.T) {
	queue := udpPacketQueue{packets: make([]Message, 0, 2)}
	queue.push(Message{1})
	queue.push(Message{2})

	if got := queue.pop(); len(got) != 1 || got[0] != 1 {
		t.Fatalf("first packet = %v", got)
	}
	if got := queue.pop(); len(got) != 1 || got[0] != 2 {
		t.Fatalf("second packet = %v", got)
	}
	underlying := &queue.packets[:cap(queue.packets)][0]
	queue.push(Message{3})
	queue.push(Message{4})
	queue.pop()
	queue.pop()
	if underlying != &queue.packets[:cap(queue.packets)][0] {
		t.Fatal("queue backing storage changed")
	}
}

func BenchmarkUdpPacketQueue(b *testing.B) {
	queue := udpPacketQueue{packets: make([]Message, 0, 32)}
	packet := make(Message, 1500)
	b.ReportAllocs()
	for b.Loop() {
		queue.push(packet)
		_ = queue.pop()
	}
}

func BenchmarkUdpReceiveBufferPool(b *testing.B) {
	configs.GetConfigFile()
	transport := NewUDPTransport()
	buffer := transport.acquireReceiveBuffer()
	transport.releaseReceiveBuffer(buffer)
	b.ReportAllocs()
	for b.Loop() {
		buffer = transport.acquireReceiveBuffer()
		transport.releaseReceiveBuffer(buffer)
	}
}
