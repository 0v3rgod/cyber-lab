// fastscan: scanner de portas TCP concorrente para laboratório.
//
// AVISO: use somente em máquinas suas ou com autorização por escrito.
//
// Uso:
//
//	fastscan -host 127.0.0.1 -ports 1-1024 -workers 200 -timeout 500ms
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type result struct {
	Port   int    `json:"port"`
	State  string `json:"state"`
	Banner string `json:"banner,omitempty"`
}

func parsePorts(spec string) ([]int, error) {
	seen := map[int]bool{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			limits := strings.SplitN(part, "-", 2)
			start, err1 := strconv.Atoi(strings.TrimSpace(limits[0]))
			end, err2 := strconv.Atoi(strings.TrimSpace(limits[1]))
			if err1 != nil || err2 != nil || start > end {
				return nil, fmt.Errorf("intervalo inválido: %s", part)
			}
			for p := start; p <= end; p++ {
				seen[p] = true
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil {
				return nil, fmt.Errorf("porta inválida: %s", part)
			}
			seen[p] = true
		}
	}
	ports := make([]int, 0, len(seen))
	for p := range seen {
		if p > 0 && p <= 65535 {
			ports = append(ports, p)
		}
	}
	sort.Ints(ports)
	return ports, nil
}

func scan(host string, port int, timeout time.Duration) (result, bool) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return result{}, false
	}
	defer conn.Close()

	banner := ""
	conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 1024)
	if n, err := conn.Read(buf); err == nil && n > 0 {
		line := strings.SplitN(string(buf[:n]), "\n", 2)[0]
		banner = strings.TrimSpace(line)
	}
	return result{Port: port, State: "aberto", Banner: banner}, true
}

func main() {
	host := flag.String("host", "127.0.0.1", "alvo (IP ou hostname)")
	portsSpec := flag.String("ports", "1-1024", `portas: "22,80,443" ou "1-1024"`)
	timeout := flag.Duration("timeout", 500*time.Millisecond, "timeout por porta")
	workers := flag.Int("workers", 200, "conexões simultâneas")
	jsonOut := flag.String("json", "", "salva o resultado em JSON")
	flag.Parse()

	ports, err := parsePorts(*portsSpec)
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro:", err)
		os.Exit(1)
	}

	fmt.Printf("alvo: %s | %d portas | timeout %s | %d workers\n", *host, len(ports), *timeout, *workers)
	start := time.Now()

	jobs := make(chan int)
	results := make(chan result)
	var wg sync.WaitGroup

	for i := 0; i < *workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range jobs {
				if r, ok := scan(*host, port, *timeout); ok {
					results <- r
				}
			}
		}()
	}
	go func() {
		for _, p := range ports {
			jobs <- p
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()

	open := make([]result, 0)
	for r := range results {
		open = append(open, r)
	}
	sort.Slice(open, func(i, j int) bool { return open[i].Port < open[j].Port })
	for _, r := range open {
		if r.Banner != "" {
			fmt.Printf("  %5d/tcp aberto  %s\n", r.Port, r.Banner)
		} else {
			fmt.Printf("  %5d/tcp aberto\n", r.Port)
		}
	}
	elapsed := time.Since(start)
	fmt.Printf("%d porta(s) aberta(s) em %s\n", len(open), elapsed.Round(time.Millisecond))

	if *jsonOut != "" {
		data := map[string]any{
			"target":  *host,
			"scanned": len(ports),
			"open":    open,
			"seconds": elapsed.Seconds(),
		}
		payload, _ := json.MarshalIndent(data, "", "  ")
		if err := os.WriteFile(*jsonOut, payload, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "erro ao salvar JSON:", err)
			os.Exit(1)
		}
		fmt.Println("resultado salvo em", *jsonOut)
	}
}
