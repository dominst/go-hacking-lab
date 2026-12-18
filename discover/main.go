package main

import (
	"fmt"
	"net"
	"os"
	"sync"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: discover <CIDR>")
		fmt.Println("Example: discover 192.168.1.0/24")
		os.Exit(1)
	}

	cidr := os.Args[1]
	ips, err := hosts(cidr)
	if err != nil {
		fmt.Printf("Invalid CIDR: %s\n", err)
		os.Exit(1)
	}

	fmt.Printf("Scanning %s (%d hosts) ...\n\n", cidr, len(ips))

	// Limit concurrency to avoid overwhelming the network
	const maxConcurrent = 100
	sem := make(chan struct{}, maxConcurrent)

	var wg sync.WaitGroup
	var mu sync.Mutex // protects alive slice
	var alive []string

	for _, ip := range ips {
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			if probe(host) {
				mu.Lock()
				alive = append(alive, host)
				mu.Unlock()
				fmt.Printf("  [UP] %s\n", host)
			}
		}(ip)
	}

	wg.Wait()
	fmt.Printf("\nDone. %d host(s) up.\n", len(alive))
}

// probe attempts a TCP connection to the host on a set of common ports.
// If any port responds, the host is considered alive.
func probe(host string) bool {
	// These ports are chosen because at least one is likely open on any active device:
	// routers, phones, laptops, printers, smart TVs all tend to expose one of these.
	ports := []string{"80", "443", "22", "53", "8080"}
	for _, port := range ports {
		address := net.JoinHostPort(host, port)
		conn, err := net.DialTimeout("tcp", address, 500*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true
		}
	}
	return false
}

// hosts returns all usable IP addresses in a CIDR range.
// For example, 192.168.1.0/24 yields 192.168.1.1 through 192.168.1.254.
func hosts(cidr string) ([]string, error) {
	ip, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}

	networkAddr := ip.Mask(network.Mask)
	broadcastAddr := broadcast(network)

	var ips []string
	for ip = ip.Mask(network.Mask); network.Contains(ip); increment(ip) {
		// Skip the network address (first) and broadcast address (last),
		// computed from the mask so this is correct for any prefix length.
		if ip.Equal(networkAddr) || ip.Equal(broadcastAddr) {
			continue
		}
		ips = append(ips, ip.String())
	}
	return ips, nil
}

// broadcast returns the broadcast address of a network: the network address
// with every host bit set to 1.
func broadcast(network *net.IPNet) net.IP {
	ip := network.IP.Mask(network.Mask)
	b := make(net.IP, len(ip))
	for i := range ip {
		b[i] = ip[i] | ^network.Mask[i]
	}
	return b
}

// increment advances an IP address by one.
func increment(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}
