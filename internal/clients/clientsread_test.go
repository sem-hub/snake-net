package clients

import "testing"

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
