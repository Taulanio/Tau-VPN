//go:build darwin

package main

import (
	"net"
	"syscall"
	"time"
)

const ipBoundIf = 25 // IP_BOUND_IF (netinet/in.h): сокет уходит только через этот адаптер

// ifaceDialer — соединения через выбранный адаптер мимо маршрутов других VPN.
// Не проверено на настоящем Mac (на ПК владельца Mac нет).
func ifaceDialer(ifIndex int) *net.Dialer {
	return &net.Dialer{Timeout: 6 * time.Second, Control: func(network, address string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBoundIf, ifIndex)
		})
		if err != nil {
			return err
		}
		return serr
	}}
}
