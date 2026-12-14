//go:build !darwin && !linux

package transport

import (
	"net/netip"

	"github.com/pion/transport/v5"
)

func candidateInterfaceNet(base transport.Net, _ map[int][]netip.Addr) transport.Net { return base }
