// fastscan: scanner de portas TCP concorrente para laboratório.
//
// AVISO: use somente em máquinas suas ou com autorização por escrito.
// Alvos fora de rede privada/loopback exigem -autorizado.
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
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const portaMax = 65535

var portasHTTP = map[int]bool{80: true, 8000: true, 8080: true}

type result struct {
	Port         int     `json:"port"`
	State        string  `json:"state"`
	Banner       string  `json:"banner,omitempty"`
	Milliseconds float64 `json:"ms"`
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
			if err1 != nil || err2 != nil {
				return nil, fmt.Errorf(`porta inválida: %q (use "22,80,443" ou "1-1024")`, part)
			}
			if start > end {
				return nil, fmt.Errorf("intervalo invertido: %q (início maior que o fim)", part)
			}
			if start < 1 || end > portaMax {
				return nil, fmt.Errorf("porta(s) fora da faixa 1-%d: %q", portaMax, part)
			}
			for p := start; p <= end; p++ {
				seen[p] = true
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil {
				return nil, fmt.Errorf(`porta inválida: %q (use "22,80,443" ou "1-1024")`, part)
			}
			if p < 1 || p > portaMax {
				return nil, fmt.Errorf("porta fora da faixa 1-%d: %q", portaMax, part)
			}
			seen[p] = true
		}
	}
	if len(seen) == 0 {
		return nil, fmt.Errorf("nenhuma porta informada")
	}
	ports := make([]int, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports, nil
}

// Redes tratadas como "do laboratório": RFC 1918, loopback, link-local,
// CGNAT (Tailscale etc.) e os equivalentes IPv6. Lista explícita para dar
// o mesmo resultado do scanner.py.
var redesLocais = []*net.IPNet{
	mustCIDR("10.0.0.0/8"),
	mustCIDR("172.16.0.0/12"),
	mustCIDR("192.168.0.0/16"),
	mustCIDR("127.0.0.0/8"),
	mustCIDR("169.254.0.0/16"),
	mustCIDR("100.64.0.0/10"),
	mustCIDR("::1/128"),
	mustCIDR("fc00::/7"),
	mustCIDR("fe80::/10"),
}

func mustCIDR(cidr string) *net.IPNet {
	_, rede, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return rede
}

func alvoLocal(ip net.IP) bool {
	for _, rede := range redesLocais {
		if rede.Contains(ip) {
			return true
		}
	}
	return false
}

// resolverAlvo resolve o host uma única vez (e valida a autorização).
// Prefere IPv4, como o scanner.py.
func resolverAlvo(host string, autorizado bool) (string, error) {
	ips, err := net.LookupIP(host)
	if err != nil {
		return "", fmt.Errorf("não foi possível resolver %s: %w", host, err)
	}
	if !autorizado {
		for _, ip := range ips {
			if !alvoLocal(ip) {
				return "", fmt.Errorf("%s resolve para %s, que não é local/privado; use -autorizado somente com permissão", host, ip)
			}
		}
	}
	for _, ip := range ips {
		if ip.To4() != nil {
			return ip.String(), nil
		}
	}
	return ips[0].String(), nil
}

func scan(host string, port int, timeout time.Duration) (result, bool) {
	inicio := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return result{}, false
	}
	defer conn.Close()

	banner := ""
	conn.SetDeadline(time.Now().Add(timeout))
	if portasHTTP[port] {
		conn.Write([]byte("HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n"))
	}
	buf := make([]byte, 1024)
	if n, err := conn.Read(buf); err == nil && n > 0 {
		line := strings.SplitN(string(buf[:n]), "\n", 2)[0]
		banner = strings.TrimSpace(line)
	}
	ms := float64(time.Since(inicio).Microseconds()) / 1000
	return result{Port: port, State: "aberto", Banner: banner, Milliseconds: ms}, true
}

func main() {
	host := flag.String("host", "127.0.0.1", "alvo (IP ou hostname)")
	portsSpec := flag.String("ports", "1-1024", `portas: "22,80,443" ou "1-1024"`)
	timeout := flag.Duration("timeout", 500*time.Millisecond, "timeout por porta")
	workers := flag.Int("workers", 200, "conexões simultâneas")
	autorizado := flag.Bool("autorizado", false, "confirma autorização para alvo fora de rede privada/loopback")
	jsonOut := flag.String("json", "", "salva o resultado em JSON")
	flag.Parse()

	ports, err := parsePorts(*portsSpec)
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro:", err)
		os.Exit(2)
	}
	if *jsonOut != "" {
		if err := os.MkdirAll(filepath.Dir(*jsonOut), 0o755); err != nil {
			fmt.Fprintln(os.Stderr, "erro ao criar diretório do JSON:", err)
			os.Exit(1)
		}
	}
	target, err := resolverAlvo(*host, *autorizado)
	if err != nil {
		fmt.Fprintln(os.Stderr, "erro:", err)
		os.Exit(2)
	}

	fmt.Printf("alvo: %s (%s) | %d portas | timeout %s | %d workers\n", *host, target, len(ports), *timeout, *workers)
	start := time.Now()

	jobs := make(chan int)
	results := make(chan result)
	var wg sync.WaitGroup

	for i := 0; i < *workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range jobs {
				if r, ok := scan(target, port, *timeout); ok {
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
		if err := os.WriteFile(*jsonOut, append(payload, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "erro ao salvar JSON:", err)
			os.Exit(1)
		}
		fmt.Println("resultado salvo em", *jsonOut)
	}
}
