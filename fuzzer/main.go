package main

import (
	_ "embed"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

//go:embed wordlist.txt
var wordlistData string

// result holds the outcome of probing a single path.
type result struct {
	path   string
	status int
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: fuzzer <url>")
		fmt.Println("Example: fuzzer http://localhost")
		os.Exit(1)
	}

	target := os.Args[1]
	words := parseWordlist(wordlistData)

	fmt.Printf("Fuzzing %s with %d paths ...\n\n", target, len(words))

	// Shared HTTP client — reuses connections and enforces a timeout per request
	client := &http.Client{
		Timeout: 3 * time.Second,
		// Do not follow redirects — a redirect is itself a finding
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	const maxConcurrent = 20
	sem := make(chan struct{}, maxConcurrent)

	var wg sync.WaitGroup
	results := make(chan result)

	for _, word := range words {
		wg.Add(1)
		go func(path string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			url := target + "/" + path
			status, err := probe(client, url)
			if err != nil {
				return
			}

			// Ignore 404 — path does not exist
			// Report everything else: 200, 301, 302, 403, 500, etc.
			if status != 404 {
				results <- result{path: path, status: status}
			}
		}(word)
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	found := 0
	for r := range results {
		fmt.Printf("  [%d] /%s\n", r.status, r.path)
		found++
	}

	if found == 0 {
		fmt.Println("  Nothing found.")
	}

	fmt.Printf("\nDone. %d path(s) found.\n", found)
}

// probe sends a GET request to the given URL and returns the HTTP status code.
func probe(client *http.Client, url string) (int, error) {
	resp, err := client.Get(url)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// parseWordlist splits embedded wordlist data into individual path strings.
func parseWordlist(data string) []string {
	var words []string
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			words = append(words, line)
		}
	}
	return words
}
