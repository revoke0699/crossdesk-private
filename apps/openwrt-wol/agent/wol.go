package main

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

// ParseMAC accepts the canonical wire form only: aa:bb:cc:dd:ee:ff.
func ParseMAC(text string) (net.HardwareAddr, error) {
	if len(text) != 17 || text != strings.ToLower(text) || strings.Count(text, ":") != 5 {
		return nil, errors.New("invalid MAC address")
	}
	mac, err := net.ParseMAC(text)
	if err != nil || len(mac) != 6 {
		return nil, errors.New("invalid MAC address")
	}
	return mac, nil
}

func MagicPacket(mac net.HardwareAddr) []byte {
	packet := make([]byte, 0, 102)
	for i := 0; i < 6; i++ {
		packet = append(packet, 0xff)
	}
	for i := 0; i < 16; i++ {
		packet = append(packet, mac...)
	}
	return packet
}

type broadcastTarget struct {
	iface string
	local net.IP
	dest  net.IP
}

func broadcastTargets(names []string) ([]broadcastTarget, error) {
	wanted := map[string]bool{}
	for _, name := range names {
		wanted[name] = true
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var targets []broadcastTarget
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagBroadcast == 0 ||
			iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if len(wanted) > 0 && !wanted[iface.Name] {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			network, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip := network.IP.To4()
			mask := network.Mask
			if len(mask) == net.IPv6len {
				mask = mask[12:]
			}
			if ip == nil || len(mask) != net.IPv4len {
				continue
			}
			dest := make(net.IP, net.IPv4len)
			for i := range dest {
				dest[i] = ip[i] | ^mask[i]
			}
			targets = append(targets, broadcastTarget{iface.Name, ip, dest})
		}
	}
	return targets, nil
}

// SendMagicPacket broadcasts on every IPv4 subnet of the named interfaces, or
// of all broadcast-capable interfaces when none are named.
func SendMagicPacket(mac net.HardwareAddr, interfaces []string) (int, error) {
	targets, err := broadcastTargets(interfaces)
	if err != nil {
		return 0, err
	}
	if len(targets) == 0 {
		return 0, errors.New("no usable IPv4 interface")
	}
	packet := MagicPacket(mac)
	sent := 0
	var last error
	for _, target := range targets {
		conn, err := net.DialUDP("udp4", &net.UDPAddr{IP: target.local},
			&net.UDPAddr{IP: target.dest, Port: 9})
		if err != nil {
			last = fmt.Errorf("%s: %w", target.iface, err)
			continue
		}
		// Sleeping NICs can miss a single frame.
		for i := 0; i < 3; i++ {
			_, err = conn.Write(packet)
		}
		conn.Close()
		if err != nil {
			last = fmt.Errorf("%s: %w", target.iface, err)
			continue
		}
		sent++
	}
	if sent == 0 {
		return 0, last
	}
	return sent, nil
}
