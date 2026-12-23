// Package utils provides utility functions and types for general-purpose operations, including circular buffers.
package utils

import (
	"sync"
)

type CircularBuffer struct {
	buffer       []interface{}
	size         int
	readPointer  int
	writePointer int
	count        int
	lock         sync.Mutex
}

func NewCircularBuffer(size int) *CircularBuffer {
	return &CircularBuffer{
		buffer:       make([]interface{}, size),
		size:         size,
		readPointer:  0,
		writePointer: 0,
		count:        0,
		lock:         sync.Mutex{},
	}
}
func (c *CircularBuffer) Push(data interface{}) interface{} {
	c.lock.Lock()
	var evicted interface{}
	if c.count == c.size {
		evicted = c.buffer[c.readPointer]
		c.readPointer = (c.readPointer + 1) % c.size
	} else {
		c.count++
	}
	c.buffer[c.writePointer] = data
	c.writePointer = (c.writePointer + 1) % c.size
	c.lock.Unlock()
	return evicted
}

func (c *CircularBuffer) Find(comp func(index interface{}) bool) (interface{}, bool) {
	c.lock.Lock()
	defer c.lock.Unlock()

	if c.count == 0 {
		return nil, false
	}

	for i := 0; i < c.count; i++ {
		index := (c.readPointer + i) % c.size
		if comp(c.buffer[index]) {
			result := c.buffer[index]
			if data, ok := result.([]byte); ok {
				result = append([]byte(nil), data...)
			}
			return result, true
		}
	}
	return nil, false
}

func (c *CircularBuffer) Snapshot() []interface{} {
	c.lock.Lock()
	defer c.lock.Unlock()

	if c.count == 0 {
		return nil
	}

	result := make([]interface{}, 0, c.count)
	for i := 0; i < c.count; i++ {
		index := (c.readPointer + i) % c.size
		data := c.buffer[index]
		if buf, ok := data.([]byte); ok {
			data = append([]byte(nil), buf...)
		}
		result = append(result, data)
	}

	return result
}
