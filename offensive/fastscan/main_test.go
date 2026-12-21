package main

import (
	"net"
	"reflect"
	"testing"
)

func TestParsePorts(t *testing.T) {
	casos := []struct {
		nome  string
		spec  string
		quero []int
		erro  bool
	}{
		{"lista", "22,80,443", []int{22, 80, 443}, false},
		{"intervalo", "1-3", []int{1, 2, 3}, false},
		{"mistura", "80,100-101", []int{80, 100, 101}, false},
		{"duplicadas", "22,22,20-22", []int{20, 21, 22}, false},
		{"espaços", " 22 , 80 ", []int{22, 80}, false},
		{"invertido", "100-50", nil, true},
		{"fora da faixa", "70000", nil, true},
		{"intervalo enorme", "1-99999999999", nil, true},
		{"texto", "abc", nil, true},
		{"intervalo com texto", "1-abc", nil, true},
		{"zero", "0", nil, true},
		{"vazio", "", nil, true},
	}
	for _, caso := range casos {
		t.Run(caso.nome, func(t *testing.T) {
			portas, err := parsePorts(caso.spec)
			if caso.erro {
				if err == nil {
					t.Fatalf("esperava erro para %q, veio %v", caso.spec, portas)
				}
				return
			}
			if err != nil {
				t.Fatalf("erro inesperado para %q: %v", caso.spec, err)
			}
			if !reflect.DeepEqual(portas, caso.quero) {
				t.Fatalf("parsePorts(%q) = %v, esperava %v", caso.spec, portas, caso.quero)
			}
		})
	}
}

func TestAlvoLocal(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "192.168.1.10", "10.0.0.5", "172.20.5.5", "100.78.69.110", "::1", "fd00::1"} {
		if !alvoLocal(net.ParseIP(ip)) {
			t.Errorf("%s deveria ser considerado local/privado", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "203.0.113.10", "1.1.1.1"} {
		if alvoLocal(net.ParseIP(ip)) {
			t.Errorf("%s não deveria ser considerado local/privado", ip)
		}
	}
}

func TestResolverAlvo(t *testing.T) {
	if ip, err := resolverAlvo("127.0.0.1", false); err != nil || ip != "127.0.0.1" {
		t.Fatalf("127.0.0.1: ip=%q err=%v", ip, err)
	}
	if _, err := resolverAlvo("8.8.8.8", false); err == nil {
		t.Fatal("esperava recusa de IP público sem autorização")
	}
	if ip, err := resolverAlvo("8.8.8.8", true); err != nil || ip != "8.8.8.8" {
		t.Fatalf("8.8.8.8 autorizado: ip=%q err=%v", ip, err)
	}
}
