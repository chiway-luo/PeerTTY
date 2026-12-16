package bridge

import (
	"net"
	"time"
)

// Pipe keeps the bridge's ordered FIN/ACK protocol for an in-process endpoint.
// Independent directions allow a half-close without a loopback TCP listener.
func Pipe() (Endpoint, net.Conn) {
	left, right := net.Pipe()
	back, forward := net.Pipe()
	return &duplex{left, back}, &duplex{forward, right}
}

type duplex struct {
	net.Conn // read half, also provides the in-memory addresses
	write    net.Conn
}

func (c *duplex) Write(b []byte) (int, error)        { return c.write.Write(b) }
func (c *duplex) CloseWrite() error                  { return c.write.Close() }
func (c *duplex) Close() error                       { c.CloseWrite(); return c.Conn.Close() }
func (c *duplex) SetWriteDeadline(t time.Time) error { return c.write.SetWriteDeadline(t) }
func (c *duplex) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}
