package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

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
			// Extract the Server header which reveals software and version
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

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: scanner <host>")
		fmt.Println("Example: scanner scanme.nmap.org")
		os.Exit(1)
	}

	host := os.Args[1]
	fmt.Printf("Scanning %s ...\n\n", host)

	commonPorts := []int{
		21,   // FTP
		22,   // SSH
		23,   // Telnet
		25,   // SMTP
		53,   // DNS
		80,   // HTTP
		110,  // POP3
		143,  // IMAP
		443,  // HTTPS
		445,  // SMB
		3306, // MySQL
		3389, // RDP
		5432, // PostgreSQL
		6379, // Redis
		8080, // HTTP alt
		8443, // HTTPS alt
	}

	openPorts := 0
	for _, port := range commonPorts {
		if scanPort(host, port) {
			banner := grabBanner(host, port)
			if banner != "" {
				fmt.Printf("  [OPEN] %-5d  %s\n", port, banner)
			} else {
				fmt.Printf("  [OPEN] %d\n", port)
			}
			openPorts++
		}
	}

	if openPorts == 0 {
		fmt.Println("  No open ports found.")
	}

	fmt.Printf("\nDone. %d open port(s) found.\n", openPorts)
}
