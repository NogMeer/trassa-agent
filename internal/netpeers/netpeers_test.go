// SPDX-License-Identifier: AGPL-3.0-only

package netpeers

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/NogMeer/trassa-agent/gen/trassa/agent/v1"
)

// enc — адрес и порт в формате /proc/net/* (слова в порядке little-endian).
func enc(ap string) string {
	a := netip.MustParseAddrPort(ap)
	raw := a.Addr().AsSlice()
	for i := 0; i < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	return fmt.Sprintf("%X:%04X", raw, a.Port())
}

type row struct {
	local, remote string
	st            int
}

func table(rows ...row) string {
	var b strings.Builder
	b.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	for i, r := range rows {
		fmt.Fprintf(&b, "%4d: %s %s %02X 00000000:00000000 00:00000000 00000000   997        0 1%d 1 0000000000000000 20 4 30 10 -1\n",
			i, enc(r.local), enc(r.remote), r.st, i)
	}
	return b.String()
}

func dir(t *testing.T, files map[string]string) {
	t.Helper()
	d := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := Source
	Source = d
	t.Cleanup(func() { Source = old })
}

func TestAddrPort(t *testing.T) {
	// Пример из proc(5): 0100007F:0035 — 127.0.0.1:53.
	if a, ok := addrPort("0100007F:0035"); !ok || a.String() != "127.0.0.1:53" {
		t.Fatalf("IPv4: %v %v", a, ok)
	}
	// IPv4-in-IPv6 из tcp6 снимается до IPv4.
	if a, ok := addrPort(enc("[::ffff:203.0.113.5]:443")); !ok || a.String() != "203.0.113.5:443" {
		t.Fatalf("IPv4-in-IPv6: %v %v", a, ok)
	}
	if a, ok := addrPort(enc("[2001:db8::7]:8443")); !ok || a.String() != "[2001:db8::7]:8443" {
		t.Fatalf("IPv6: %v %v", a, ok)
	}
	for _, bad := range []string{"", "0100007F", "ZZ00007F:0035", "0100007F:ZZZZ", "01007F:0035"} {
		if _, ok := addrPort(bad); ok {
			t.Fatalf("принят %q", bad)
		}
	}
}

func run(t *testing.T, addrs []string, window uint32) *agentv1.NetPeersResult {
	t.Helper()
	r, err := Run(context.Background(), &agentv1.NetPeersParams{Addresses: addrs, WindowMs: window})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRunDirectionAndFilter(t *testing.T) {
	dir(t, map[string]string{
		"tcp": table(
			row{"0.0.0.0:443", "0.0.0.0:0", stListen},
			row{"10.0.0.2:5432", "0.0.0.0:0", stListen},
			// Входящие на 443 от адреса парка (2 соединения) и от клиента VPN (не в списке — наружу не уходит).
			row{"198.51.100.1:443", "203.0.113.5:50001", stEstablished},
			row{"198.51.100.1:443", "203.0.113.5:50002", stEstablished},
			row{"198.51.100.1:443", "192.0.2.77:61000", stEstablished},
			// Исходящее к адресу парка на 8443.
			row{"198.51.100.1:40000", "203.0.113.9:8443", stEstablished},
			// Слушатель 5432 только на 10.0.0.2: соединение с другого локального адреса с тем же портом — исходящее.
			row{"198.51.100.1:5432", "10.0.0.3:41000", stEstablished},
			// Не ESTABLISHED (TIME_WAIT) — не считается.
			row{"198.51.100.1:40001", "203.0.113.9:8443", 0x06},
		),
		"tcp6": table(
			row{"[::]:22", "[::]:0", stListen},
			row{"[::ffff:198.51.100.1]:22", "[::ffff:203.0.113.9]:51000", stEstablished},
			row{"[2001:db8::1]:45000", "[2001:db8::7]:443", stEstablished},
		),
		"udp": table(
			row{"0.0.0.0:51820", "0.0.0.0:0", stClose},
			// Подключённый UDP: исходящее к 203.0.113.5:443 (QUIC клиента), входящее на занятый 51820.
			row{"198.51.100.1:39000", "203.0.113.5:443", stEstablished},
			row{"198.51.100.1:51820", "203.0.113.9:40000", stEstablished},
		),
	})
	r := run(t, []string{"203.0.113.5", "203.0.113.9", "10.0.0.3", "2001:db8::7"}, 0)
	got := map[string]uint32{}
	for _, p := range r.GetPeers() {
		got[fmt.Sprintf("%s %s %s %d", p.GetAddress(), p.GetProtocol(), p.GetDirection(), p.GetPort())] = p.GetConnections()
	}
	want := map[string]uint32{
		"203.0.113.5 NET_PEER_PROTOCOL_TCP NET_PEER_DIRECTION_INBOUND 443":   2,
		"203.0.113.9 NET_PEER_PROTOCOL_TCP NET_PEER_DIRECTION_OUTBOUND 8443": 1,
		"10.0.0.3 NET_PEER_PROTOCOL_TCP NET_PEER_DIRECTION_OUTBOUND 41000":   1,
		"203.0.113.9 NET_PEER_PROTOCOL_TCP NET_PEER_DIRECTION_INBOUND 22":    1,
		"2001:db8::7 NET_PEER_PROTOCOL_TCP NET_PEER_DIRECTION_OUTBOUND 443":  1,
		"203.0.113.5 NET_PEER_PROTOCOL_UDP NET_PEER_DIRECTION_OUTBOUND 443":  1,
		"203.0.113.9 NET_PEER_PROTOCOL_UDP NET_PEER_DIRECTION_INBOUND 51820": 1,
	}
	if len(got) != len(want) {
		t.Fatalf("записи: %v", got)
	}
	for k, n := range want {
		if got[k] != n {
			t.Fatalf("%s: %d, все: %v", k, got[k], got)
		}
	}
	for _, p := range r.GetPeers() {
		if p.GetAddress() == "192.0.2.77" {
			t.Fatal("адрес не из списка ушёл наружу")
		}
	}
	if r.GetSamples() != 1 || r.GetTruncated() {
		t.Fatalf("снимки %d, усечение %v", r.GetSamples(), r.GetTruncated())
	}
}

// Адрес возвращается в написании панели, даже если в списке он IPv4-in-IPv6, а в таблице — IPv4.
func TestRunKeepsPanelSpelling(t *testing.T) {
	dir(t, map[string]string{"tcp": table(row{"198.51.100.1:40000", "203.0.113.9:443", stEstablished})})
	r := run(t, []string{"::ffff:203.0.113.9"}, 0)
	if len(r.GetPeers()) != 1 || r.GetPeers()[0].GetAddress() != "::ffff:203.0.113.9" {
		t.Fatalf("%v", r.GetPeers())
	}
}

func TestRunWindowPeak(t *testing.T) {
	d := t.TempDir()
	old := Source
	Source = d
	t.Cleanup(func() { Source = old })
	frames := []string{
		table(row{"198.51.100.1:40000", "203.0.113.9:443", stEstablished}),
		table(row{"198.51.100.1:40000", "203.0.113.9:443", stEstablished}, row{"198.51.100.1:40001", "203.0.113.9:443", stEstablished}, row{"198.51.100.1:40002", "203.0.113.9:443", stEstablished}),
		table(),
	}
	write := func(i int) {
		if err := os.WriteFile(filepath.Join(d, "tcp"), []byte(frames[i]), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(0)
	n := 0
	oldSleep := sleep
	sleep = func(context.Context, time.Duration) error { n++; write(n); return nil }
	t.Cleanup(func() { sleep = oldSleep })
	r := run(t, []string{"203.0.113.9"}, 5000) // снимки на 0, 2 и 4 с
	if r.GetSamples() != 3 || len(r.GetPeers()) != 1 || r.GetPeers()[0].GetConnections() != 3 {
		t.Fatalf("снимки %d, записи %v", r.GetSamples(), r.GetPeers())
	}
}

func TestRunUnavailable(t *testing.T) {
	dir(t, map[string]string{"udp": table()})
	if _, err := Run(context.Background(), &agentv1.NetPeersParams{Addresses: []string{"203.0.113.9"}}); err == nil {
		t.Fatal("без таблиц TCP — ошибка")
	}
}

func TestRunTruncated(t *testing.T) {
	var rows []row
	var addrs []string
	for i := 0; i < MaxAddresses; i++ {
		a := fmt.Sprintf("203.0.%d.%d", 100+i/250, 1+i%250)
		addrs = append(addrs, a)
		for p := 0; p < 5; p++ {
			rows = append(rows, row{fmt.Sprintf("198.51.100.1:%d", 30000+i*5+p), fmt.Sprintf("%s:%d", a, 1000+p), stEstablished})
		}
	}
	dir(t, map[string]string{"tcp": table(rows...)})
	r := run(t, addrs, 0)
	if !r.GetTruncated() || len(r.GetPeers()) != MaxPeers {
		t.Fatalf("усечение %v, записей %d", r.GetTruncated(), len(r.GetPeers()))
	}
}

func TestValidate(t *testing.T) {
	ok := &agentv1.NetPeersParams{Addresses: []string{"203.0.113.9", "2001:db8::7", "10.0.0.3"}, WindowMs: 30000}
	if err := Validate(ok); err != nil {
		t.Fatal(err)
	}
	many := make([]string, MaxAddresses+1)
	for i := range many {
		many[i] = fmt.Sprintf("203.0.%d.%d", 100+i/250, 1+i%250)
	}
	bad := []*agentv1.NetPeersParams{
		{},
		{Addresses: many},
		{Addresses: []string{"example.com"}},
		{Addresses: []string{"fe80::1%eth0"}},
		{Addresses: []string{"127.0.0.1"}},
		{Addresses: []string{"169.254.169.254"}},
		{Addresses: []string{"0.0.0.0"}},
		{Addresses: []string{"224.0.0.1"}},
		{Addresses: []string{"203.0.113.9", "::ffff:203.0.113.9"}},
		{Addresses: []string{"203.0.113.9"}, WindowMs: 30001},
	}
	for i, p := range bad {
		if Validate(p) == nil {
			t.Fatalf("случай %d принят: %v", i, p)
		}
	}
	// Лишнее поле (неизвестный номер) — отказ.
	raw, _ := proto.Marshal(ok)
	raw = protowire.AppendTag(raw, 99, protowire.VarintType)
	raw = protowire.AppendVarint(raw, 1)
	var extra agentv1.NetPeersParams
	if err := proto.Unmarshal(raw, &extra); err != nil {
		t.Fatal(err)
	}
	if Validate(&extra) == nil {
		t.Fatal("лишнее поле принято")
	}
}
