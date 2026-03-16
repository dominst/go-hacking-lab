package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// result holds the outcome of scanning a single port.
type result struct {
	port   int
	banner string
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: scanner <host>")
		fmt.Println("Example: scanner scanme.nmap.org")
		os.Exit(1)
	}

	host := os.Args[1]
	fmt.Printf("Scanning %s ...\n\n", host)

	// Scan all 65535 ports concurrently.
	// A semaphore (buffered channel) limits how many goroutines run at once
	// to avoid overwhelming the target or exhausting local file descriptors.
	const maxConcurrent = 500
	sem := make(chan struct{}, maxConcurrent)

	var wg sync.WaitGroup
	results := make(chan result)

	for port := 1; port <= 65535; port++ {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			sem <- struct{}{}        // acquire slot
			defer func() { <-sem }() // release slot

			if scanPort(host, p) {
				results <- result{port: p, banner: grabBanner(host, p)}
			}
		}(port)
	}

	// Close the results channel once all goroutines finish
	go func() {
		wg.Wait()
		close(results)
	}()

	// Collect results
	var open []result
	for r := range results {
		open = append(open, r)
	}

	// Sort by port number for clean output
	sort.Slice(open, func(i, j int) bool {
		return open[i].port < open[j].port
	})

	for _, r := range open {
		if r.banner != "" {
			fmt.Printf("  [OPEN] %-5d  %s\n", r.port, r.banner)
		} else {
			fmt.Printf("  [OPEN] %d\n", r.port)
		}
	}

	if len(open) == 0 {
		fmt.Println("  No open ports found.")
	}

	fmt.Printf("\nDone. %d open port(s) found.\n", len(open))
}

// scanPort attempts a TCP connection to host:port.
// Returns true if the port is open (connection succeeded).
func scanPort(host string, port int) bool {
	address := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", address, 1*time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// grabBanner connects to host:port and tries to read the service banner.
// For HTTP it sends a HEAD request first; other services send banners immediately.
func grabBanner(host string, port int) string {
	address := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	// HTTP needs a request before it responds
	if port == 80 || port == 8080 || port == 8443 || port == 443 {
		_, _ = fmt.Fprintf(conn, "HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n", host)
		scanner := bufio.NewScanner(conn)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(strings.ToLower(line), "server:") {
				return strings.TrimSpace(line)
			}
		}
		return ""
	}

	// All other services (SSH, MySQL, FTP, etc.) send a banner immediately
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return ""
	}

	// Clean up non-printable characters
	banner := strings.Map(func(r rune) rune {
		if r >= 32 && r < 127 {
			return r
		}
		return -1
	}, string(buf[:n]))

	return strings.TrimSpace(banner)
}
