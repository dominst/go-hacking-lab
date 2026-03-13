package main

import (
	"fmt"
	"net"
	"os"
	"strconv"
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
	conn.Close()
	return true
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: scanner <host>")
		fmt.Println("Example: scanner scanme.nmap.org")
		os.Exit(1)
	}

	fmt.Printf("%s \n", os.Args[0])
	host := os.Args[1]
	fmt.Printf("Scanning %s ...\n\n", host)

	// Scan the most common ports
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
			fmt.Printf("  [OPEN] %d\n", port)
			openPorts++
		}
	}

	if openPorts == 0 {
		fmt.Println("  No open ports found.")
	}

	fmt.Printf("\nDone. %d open port(s) found.\n", openPorts)
}
