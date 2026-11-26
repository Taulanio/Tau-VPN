//go:build windows

package main

import (
	"encoding/binary"
	"net"
	"syscall"
	"time"
	"unsafe"
)

const ipUnicastIf = 31 // IP_UNICAST_IF: сокет уходит только через этот адаптер (как interface-name у mihomo)

// ifaceDialer — соединения через выбранный адаптер мимо маршрутов других VPN (0/1, 128/1), как у самого mihomo.
func ifaceDialer(ifIndex int) *net.Dialer {
	return &net.Dialer{Timeout: 6 * time.Second, Control: func(network, address string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], uint32(ifIndex)) // для IPv4 номер адаптера — в сетевом порядке байт
			serr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, ipUnicastIf, int(*(*uint32)(unsafe.Pointer(&b[0]))))
		})
		if err != nil {
			return err
		}
		return serr
	}}
}
