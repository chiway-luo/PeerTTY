//go:build !darwin

package transport

import (
	"net"

	"github.com/pion/transport/v5"
)

func candidateIPFilter(transport.Net) func(net.IP) bool { return nil }
