// Fixed-concurrency HTTP/1.1 load generator for the local PHP comparison.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"
)

type httpFailure struct{ code int }

func (e httpFailure) Error() string { return fmt.Sprintf("HTTP %d", e.code) }

func get(client *http.Client, url string, expected []byte) error {
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			return err
		}
		return httpFailure{resp.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(expected)+1)))
	if err != nil {
		return err
	}
	if resp.Proto != "HTTP/1.1" || !bytes.Equal(body, expected) {
		return fmt.Errorf("unexpected response: %s %s %.160q", resp.Proto, resp.Status, body)
	}
	return nil
}

func run() error {
	if len(os.Args) != 5 {
		return fmt.Errorf("usage: client URL CONCURRENCY REQUESTS EXPECTED_BODY_FILE")
	}
	concurrency, err := strconv.Atoi(os.Args[2])
	if err != nil || concurrency <= 0 {
		return fmt.Errorf("invalid concurrency")
	}
	requests, err := strconv.Atoi(os.Args[3])
	if err != nil || requests < concurrency || requests%concurrency != 0 {
		return fmt.Errorf("requests must be a positive multiple of concurrency")
	}
	expected, err := os.ReadFile(os.Args[4])
	if err != nil {
		return err
	}
	latencies := make([]time.Duration, requests)
	ready := sync.WaitGroup{}
	ready.Add(concurrency)
	start := make(chan struct{})
	type result struct {
		failures map[int]int
		err      error
	}
	done := make(chan result, concurrency)
	opening := make(chan struct{}, 16)
	perClient := requests / concurrency
	for i := 0; i < concurrency; i++ {
		go func(offset int) {
			transport := &http.Transport{MaxConnsPerHost: 1}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			opening <- struct{}{}
			err := get(client, os.Args[1], expected)
			<-opening
			failures := make(map[int]int)
			ready.Done()
			<-start
			for j := 0; j < perClient && err == nil; j++ {
				before := time.Now()
				err = get(client, os.Args[1], expected)
				if err == nil {
					latencies[offset+j] = time.Since(before)
				} else {
					var failure httpFailure
					if errors.As(err, &failure) {
						failures[failure.code]++
						err = nil
					}
				}
			}
			done <- result{failures, err}
		}(i * perClient)
	}
	ready.Wait()
	before := time.Now()
	close(start)
	totals := make(map[int]int)
	for i := 0; i < concurrency; i++ {
		trial := <-done
		if trial.err != nil {
			return trial.err
		}
		for status, n := range trial.failures {
			totals[status] += n
		}
	}
	elapsed := time.Since(before).Seconds()
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	ok := requests
	for _, n := range totals {
		ok -= n
	}
	if ok == 0 {
		return fmt.Errorf("all requests failed: %v", totals)
	}
	latencies = latencies[requests-ok:]
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"requests": requests, "successful": ok, "http_errors": totals, "seconds": elapsed, "rps": float64(ok) / elapsed,
		"p50_ms": float64(latencies[(ok-1)/2]) / 1e6,
		"p95_ms": float64(latencies[(ok*95+99)/100-1]) / 1e6,
	})
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
