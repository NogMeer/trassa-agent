// SPDX-License-Identifier: AGPL-3.0-only

// Package netpeers — net.peers (E07, decisions/E07-link-discovery.md): установленные соединения сервера с адресами
// из списка панели. Исполняет агент без прав: /proc/net/{tcp,tcp6,udp,udp6} читаются любым пользователем. Наружу
// уходят только совпадения со списком — адрес из списка, протокол, направление, порт слушателя и число соединений;
// адреса клиентов, эфемерные порты и время соединений сервер не покидают.
package netpeers

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/NogMeer/trassa-agent/gen/trassa/agent/v1"
)

// Пределы.
const (
	MaxAddresses = 1024
	MaxWindow    = 30 * time.Second
	MaxPeers     = 4096
	// Interval — шаг снимков внутри окна.
	Interval = 2 * time.Second
)

// ErrUnavailable — ни один из файлов TCP не прочитан: снимка нет (код ошибки итога).
const ErrUnavailable = "NET_TABLE_UNAVAILABLE"

// Состояния сокета в /proc/net/* (include/net/tcp_states.h).
const (
	stEstablished = 0x01
	stClose       = 0x07 // UDP: неподключённый сокет
	stListen      = 0x0A
)

// Forbidden — адрес, который не может быть адресом парка: loopback, link-local, multicast, unspecified.
func Forbidden(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() ||
		a.IsMulticast() || a.IsUnspecified()
}

// Validate — схема параметров. Лишние поля (неизвестные номера) — отказ.
func Validate(p *agentv1.NetPeersParams) error {
	if len(p.ProtoReflect().GetUnknown()) > 0 {
		return errors.New("лишние поля в параметрах")
	}
	addrs := p.GetAddresses()
	if len(addrs) == 0 || len(addrs) > MaxAddresses {
		return fmt.Errorf("addresses: от 1 до %d", MaxAddresses)
	}
	seen := make(map[netip.Addr]struct{}, len(addrs))
	for _, s := range addrs {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return errors.New("addresses: только IP-адреса без зоны")
		}
		if Forbidden(a) {
			return errors.New("addresses: loopback, link-local, multicast и unspecified запрещены")
		}
		if _, dup := seen[a.Unmap()]; dup {
			return errors.New("addresses: повтор")
		}
		seen[a.Unmap()] = struct{}{}
	}
	if time.Duration(p.GetWindowMs())*time.Millisecond > MaxWindow {
		return errors.New("window_ms: до 30000")
	}
	return nil
}

// socket — строка таблицы сокетов.
type socket struct {
	udp    bool
	local  netip.AddrPort
	remote netip.AddrPort
	state  int
}

type key struct {
	address string
	udp     bool
	inbound bool
	port    uint16
}

// Source — корень таблиц (тест подставляет свой каталог).
var Source = "/proc/net"

// sleep — пауза между снимками (тест подменяет, чтобы не ждать).
var sleep = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Run — снимки за окно и пиковое число соединений по каждой паре. Ошибка — только если не прочитана ни одна таблица
// TCP (тогда итог пуст, вызывающий ставит код ErrUnavailable).
func Run(ctx context.Context, p *agentv1.NetPeersParams) (*agentv1.NetPeersResult, error) {
	want := make(map[netip.Addr]string, len(p.GetAddresses()))
	for _, s := range p.GetAddresses() {
		if a, err := netip.ParseAddr(s); err == nil {
			want[a.Unmap()] = s
		}
	}
	window := time.Duration(p.GetWindowMs()) * time.Millisecond
	peak := map[key]uint32{}
	var samples uint32
	for elapsed := time.Duration(0); ; elapsed += Interval {
		socks, err := snapshot()
		if err != nil {
			if samples == 0 {
				return nil, err
			}
			break
		}
		samples++
		for k, n := range match(socks, want) {
			if n > peak[k] {
				peak[k] = n
			}
		}
		if elapsed+Interval > window {
			break
		}
		if sleep(ctx, Interval) != nil {
			break
		}
	}
	keys := make([]key, 0, len(peak))
	for k := range peak {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.address != b.address {
			return a.address < b.address
		}
		if a.udp != b.udp {
			return !a.udp
		}
		if a.inbound != b.inbound {
			return !a.inbound
		}
		return a.port < b.port
	})
	res := &agentv1.NetPeersResult{Samples: samples}
	if len(keys) > MaxPeers {
		keys, res.Truncated = keys[:MaxPeers], true
	}
	for _, k := range keys {
		proto, dir := agentv1.NetPeerProtocol_NET_PEER_PROTOCOL_TCP, agentv1.NetPeerDirection_NET_PEER_DIRECTION_OUTBOUND
		if k.udp {
			proto = agentv1.NetPeerProtocol_NET_PEER_PROTOCOL_UDP
		}
		if k.inbound {
			dir = agentv1.NetPeerDirection_NET_PEER_DIRECTION_INBOUND
		}
		res.Peers = append(res.Peers, &agentv1.NetPeer{
			Address: k.address, Protocol: proto, Direction: dir, Port: uint32(k.port), Connections: peak[k],
		})
	}
	return res, nil
}

// snapshot — все четыре таблицы. Нет IPv6 или UDP — таблица пропускается; нет обеих таблиц TCP — ошибка.
func snapshot() ([]socket, error) {
	var out []socket
	tcpOK := false
	for _, f := range []struct {
		name string
		udp  bool
	}{{"tcp", false}, {"tcp6", false}, {"udp", true}, {"udp6", true}} {
		fh, err := os.Open(filepath.Join(Source, f.name))
		if err != nil {
			continue
		}
		socks, err := parse(fh, f.udp)
		_ = fh.Close()
		if err != nil {
			continue
		}
		if !f.udp {
			tcpOK = true
		}
		out = append(out, socks...)
	}
	if !tcpOK {
		return nil, errors.New("таблицы TCP не прочитаны")
	}
	return out, nil
}

// match — число соединений с адресами из списка по ключу (адрес, протокол, направление, порт слушателя) в одном
// снимке. Направление: локальный порт занят слушателем (TCP LISTEN, UDP неподключённый) на том же адресе или на
// 0.0.0.0/:: — входящее, иначе исходящее.
func match(socks []socket, want map[netip.Addr]string) map[key]uint32 {
	type lk struct {
		udp  bool
		port uint16
	}
	listeners := map[lk][]netip.Addr{}
	for _, s := range socks {
		if (!s.udp && s.state == stListen) || (s.udp && s.state == stClose && !s.remote.Addr().IsValid()) {
			k := lk{s.udp, s.local.Port()}
			listeners[k] = append(listeners[k], s.local.Addr())
		}
	}
	listening := func(s socket) bool {
		for _, a := range listeners[lk{s.udp, s.local.Port()}] {
			if a.IsUnspecified() || a == s.local.Addr() {
				return true
			}
		}
		return false
	}
	out := map[key]uint32{}
	for _, s := range socks {
		if s.state != stEstablished || !s.remote.Addr().IsValid() {
			continue
		}
		addr, ok := want[s.remote.Addr()]
		if !ok {
			continue
		}
		k := key{address: addr, udp: s.udp, port: s.remote.Port()}
		if listening(s) {
			k.inbound, k.port = true, s.local.Port()
		}
		if k.port == 0 {
			continue
		}
		out[k]++
	}
	return out
}

// parse — строки таблицы: «sl local rem st ...», адреса — шестнадцатеричные слова в порядке хоста (little-endian
// на amd64 и arm64). Нераспознанная строка пропускается: таблица ядра, а не ввод, но формат не наш.
func parse(r io.Reader, udp bool) ([]socket, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	var out []socket
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 4 {
			continue
		}
		local, ok1 := addrPort(f[1])
		remote, ok2 := addrPort(f[2])
		st, err := strconv.ParseUint(f[3], 16, 8)
		if !ok1 || !ok2 || err != nil {
			continue
		}
		s := socket{udp: udp, local: local, state: int(st)}
		// Удалённый 0.0.0.0:0 / [::]:0 — сокет без удалённой стороны.
		if !(remote.Addr().IsUnspecified() && remote.Port() == 0) {
			s.remote = remote
		}
		out = append(out, s)
	}
	return out, sc.Err()
}

// addrPort — «0100007F:0035» или 32 шестнадцатеричных знака IPv6 и порт. IPv4-in-IPv6 снимается.
func addrPort(s string) (netip.AddrPort, bool) {
	hexAddr, hexPort, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	raw, err := hex.DecodeString(hexAddr)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, false
	}
	// Каждое 32-битное слово записано в порядке хоста: переворачиваем байты слова.
	for i := 0; i < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	a, ok := netip.AddrFromSlice(raw)
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(a.Unmap(), uint16(port)), true
}
