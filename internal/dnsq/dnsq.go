// Package dnsq asks a resolver for the record types Go's own resolver does not offer as one call (DS above all),
// in plain DNS over UDP with a fall-back to TCP.
package dnsq

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"strings"
	"time"
)

// Record types.
const (
	A    = 1
	NS   = 2
	MX   = 15
	TXT  = 16
	AAAA = 28
	DS   = 43
)

// Resolver is the address asked: CF_ORIGIN_RESOLVER, else the first nameserver of /etc/resolv.conf, else 1.1.1.1.
func Resolver() string {
	if r := os.Getenv("CF_ORIGIN_RESOLVER"); r != "" {
		return r
	}
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) >= 2 && f[0] == "nameserver" && net.ParseIP(f[1]) != nil {
				return net.JoinHostPort(f[1], "53")
			}
		}
	}
	return "1.1.1.1:53"
}

func question(name string, qtype uint16, recurse bool) ([]byte, uint16) {
	id := uint16(rand.Intn(65536))
	flags := byte(0x01) // recursion desired
	if !recurse {
		flags = 0
	}
	m := []byte{byte(id >> 8), byte(id), flags, 0x00, 0, 1, 0, 0, 0, 0, 0, 0} // recursion desired, one question
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		m = append(m, byte(len(label)))
		m = append(m, label...)
	}
	m = append(m, 0, byte(qtype>>8), byte(qtype), 0, 1)
	return m, id
}

// name reads a possibly compressed name at off and returns it with the offset after it.
func readName(m []byte, off int) (string, int, error) {
	var parts []string
	end, jumps := -1, 0
	for {
		if off >= len(m) {
			return "", 0, errors.New("short answer")
		}
		l := int(m[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.Join(parts, "."), end, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(m) || jumps > 20 {
				return "", 0, errors.New("bad name")
			}
			if end < 0 {
				end = off + 2
			}
			off = (l&0x3F)<<8 | int(m[off+1])
			jumps++
		default:
			if off+1+l > len(m) {
				return "", 0, errors.New("short answer")
			}
			parts = append(parts, string(m[off+1:off+1+l]))
			off += 1 + l
		}
	}
}

func parse(m []byte, id, qtype uint16) (answers []string, truncated bool, err error) {
	if len(m) < 12 || binary.BigEndian.Uint16(m) != id {
		return nil, false, errors.New("not an answer to the question")
	}
	truncated = m[2]&0x02 != 0
	if rcode := m[3] & 0x0F; rcode != 0 && rcode != 3 { // 3: no such name, which is an answer
		return nil, truncated, fmt.Errorf("the resolver answered with error code %d", rcode)
	}
	off := 12
	for i := 0; i < int(binary.BigEndian.Uint16(m[4:])); i++ {
		if _, off, err = readName(m, off); err != nil {
			return nil, truncated, err
		}
		off += 4
	}
	for i := 0; i < int(binary.BigEndian.Uint16(m[6:])); i++ {
		if _, off, err = readName(m, off); err != nil {
			return nil, truncated, err
		}
		if off+10 > len(m) {
			return nil, truncated, errors.New("short answer")
		}
		t, n := binary.BigEndian.Uint16(m[off:]), int(binary.BigEndian.Uint16(m[off+8:]))
		off += 10
		if off+n > len(m) {
			return nil, truncated, errors.New("short answer")
		}
		d := m[off : off+n]
		if t == qtype {
			switch t {
			case A, AAAA:
				answers = append(answers, net.IP(d).String())
			case NS:
				if s, _, e := readName(m, off); e == nil {
					answers = append(answers, strings.ToLower(s))
				}
			case MX:
				if n > 2 {
					if s, _, e := readName(m, off+2); e == nil {
						answers = append(answers, strings.ToLower(s))
					}
				}
			case TXT:
				var b strings.Builder
				for p := 0; p < n; {
					l := int(d[p])
					if p+1+l > n {
						break
					}
					b.Write(d[p+1 : p+1+l])
					p += 1 + l
				}
				answers = append(answers, b.String())
			case DS:
				if n > 4 {
					answers = append(answers, fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(d), d[2], d[3], strings.ToUpper(hex.EncodeToString(d[4:]))))
				}
			}
		}
		off += n
	}
	return answers, truncated, nil
}

var silent bool

// Query returns the records of one type for a name. No such name or no such record is an empty list, not an error.
func Query(name string, qtype uint16) ([]string, error) {
	server := Resolver()
	if silent {
		return nil, fmt.Errorf("the resolver %s does not answer", server)
	}
	answers, err := ask(server, name, qtype, true)
	if errors.Is(err, errSilent) {
		silent = true // do not wait for it again in this run
		return nil, fmt.Errorf("the resolver %s did not answer", server)
	}
	return answers, err
}

var errSilent = errors.New("no answer")

// ask puts one question to one server.
func ask(server, name string, qtype uint16, recurse bool) ([]string, error) {
	q, id := question(name, qtype, recurse)
	var lastErr error
	for try := 0; try < 2; try++ {
		c, err := net.DialTimeout("udp", server, 3*time.Second)
		if err != nil {
			lastErr = err
			continue
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		c.Write(q)
		buf := make([]byte, 4096)
		n, err := c.Read(buf)
		c.Close()
		if err != nil {
			lastErr = err
			continue
		}
		answers, truncated, err := parse(buf[:n], id, qtype)
		if err != nil {
			return nil, err
		}
		if !truncated {
			return answers, nil
		}
		// too long for UDP: the same question over TCP
		t, err := net.DialTimeout("tcp", server, 3*time.Second)
		if err != nil {
			return answers, nil
		}
		defer t.Close()
		t.SetDeadline(time.Now().Add(5 * time.Second))
		t.Write(append([]byte{byte(len(q) >> 8), byte(len(q))}, q...))
		var l [2]byte
		if _, err := io.ReadFull(t, l[:]); err != nil {
			return answers, nil
		}
		full := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(t, full); err != nil {
			return answers, nil
		}
		if a, _, err := parse(full, id, qtype); err == nil {
			return a, nil
		}
		return answers, nil
	}
	return nil, fmt.Errorf("%w: %v", errSilent, lastErr)
}

// DSRecords returns the DS records of a zone. A resolver that fails on the question (some local ones do, a server that
// holds the zone itself above all) is no answer, so the servers of the parent zone, which keep the record, are asked next.
func DSRecords(zone string) ([]string, error) {
	ds, err := Query(zone, DS)
	if err == nil {
		return ds, nil
	}
	i := strings.Index(zone, ".")
	if i < 0 {
		return nil, err
	}
	servers, nsErr := Query(zone[i+1:], NS)
	if nsErr != nil || len(servers) == 0 {
		return nil, err
	}
	for n, s := range servers {
		if n == 3 {
			break
		}
		addrs, aErr := Query(s, A)
		if aErr != nil || len(addrs) == 0 {
			continue
		}
		if ds, pErr := ask(net.JoinHostPort(addrs[0], parentPort()), zone, DS, false); pErr == nil {
			return ds, nil
		}
	}
	return nil, err
}

// parentPort is 53; a test names another one.
func parentPort() string {
	if p := os.Getenv("CF_ORIGIN_PARENT_PORT"); p != "" {
		return p
	}
	return "53"
}

// Zone finds the zone a name belongs to: the nearest name, going up, that has nameservers of its own.
func Zone(name string) (string, []string) {
	labels := strings.Split(strings.TrimSuffix(strings.ToLower(name), "."), ".")
	for i := 0; i < len(labels)-1; i++ {
		z := strings.Join(labels[i:], ".")
		if ns, err := Query(z, NS); err == nil && len(ns) > 0 {
			return z, ns
		}
	}
	return "", nil
}
