// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"
)

const maxPolicy = 64 << 10

type rule struct {
	host, path string
	ip         netip.Addr
	spki       string
}

var (
	idRE    = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)
	labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	pathRE  = regexp.MustCompile(`^/[a-zA-Z0-9_./~-]*$`)
	pinRE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Conservative exclusions for IANA special-purpose ranges and cloud platform IPs.
var excluded = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range strings.Fields(`
 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16
 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.31.196.0/24 192.52.193.0/24
 192.88.99.0/24 192.168.0.0/16 192.175.48.0/24 198.18.0.0/15
 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 168.63.129.16/32
 2001::/23 2001:db8::/32 2002::/16 2620:4f:8000::/48 3fff::/20`) {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()
var v6Global = netip.MustParsePrefix("2000::/3")

func public(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.Zone() != "" || ip.Is4In6() || ip.IsPrivate() || ip.Is6() && !v6Global.Contains(ip) {
		return false
	}
	for _, block := range excluded {
		if block.Contains(ip) {
			return false
		}
	}
	return true
}
func hostname(host string) bool {
	labels := strings.Split(host, ".")
	if len(labels) < 2 || len(host) > 253 {
		return false
	}
	for _, l := range labels {
		if !labelRE.MatchString(l) || strings.HasPrefix(l, "xn--") {
			return false
		}
	}
	last := labels[len(labels)-1]
	switch last {
	case "localhost", "local", "internal", "arpa", "onion", "invalid", "lan", "home", "test":
		return false
	}
	return len(last) > 1 && strings.Trim(last, "abcdefghijklmnopqrstuvwxyz") == ""
}
func parseRule(line string) (string, rule, bool) {
	var r rule
	parts := strings.Split(line, " ")
	if len(parts) != 4 || !idRE.MatchString(parts[0]) || !strings.HasPrefix(parts[1], "https://") {
		return "", r, false
	}
	host, tail, ok := strings.Cut(strings.TrimPrefix(parts[1], "https://"), "/")
	path := "/" + tail
	if !ok || !hostname(host) || len(path) > 2048 || !pathRE.MatchString(path) || strings.Contains(path, "//") {
		return "", r, false
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return "", r, false
		}
	}
	ip, err := netip.ParseAddr(parts[2])
	if err != nil || ip.String() != parts[2] || !public(ip) || parts[3] != "-" && !pinRE.MatchString(parts[3]) {
		return "", r, false
	}
	return parts[0], rule{host, path, ip, parts[3]}, true
}

func parsePolicy(b []byte) (map[string]rule, error) {
	if len(b) > maxPolicy || !bytes.HasPrefix(b, []byte("intentlock-egress-v1\n")) || b[len(b)-1] != '\n' {
		return nil, errors.New("policy_header")
	}
	rules := map[string]rule{}
	for i, line := range strings.Split(string(b), "\n")[1:] {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id, r, ok := parseRule(line)
		_, dup := rules[id]
		if !ok || dup || len(rules) >= 256 {
			return nil, fmt.Errorf("policy_line_%d", i+2)
		}
		rules[id] = r
	}
	return rules, nil
}
func hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// Walk from / with pinned descriptors. Trusted sticky directories such as /tmp
// can only contain a trusted next component. Never open devices to test their type.
func trustedFile(path string, limit int) ([]byte, error) {
	bad := errors.New("unsafe_file")
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || len(path) > 4096 {
		return nil, bad
	}
	parent, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, bad
	}
	defer func() { unix.Close(parent) }()
	parts := strings.Split(path[1:], "/")
	var st unix.Stat_t
	for i, name := range parts {
		fd, e := unix.Openat(parent, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return nil, bad
		}
		unix.Close(parent)
		parent = fd
		if unix.Fstat(fd, &st) != nil || st.Uid != 0 && st.Uid != uint32(os.Geteuid()) {
			return nil, bad
		}
		if i < len(parts)-1 {
			if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0022 != 0 && st.Mode&unix.S_ISVTX == 0 {
				return nil, bad
			}
		} else if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0022 != 0 || st.Nlink != 1 || st.Size <= 0 || st.Size > int64(limit) {
			return nil, bad
		}
	}
	f, e := os.Open(fmt.Sprintf("/proc/self/fd/%d", parent))
	if e != nil {
		return nil, bad
	}
	defer f.Close()
	b := make([]byte, st.Size)
	if _, e = io.ReadFull(f, b); e != nil {
		return nil, bad
	}
	var after unix.Stat_t
	if unix.Fstat(parent, &after) != nil || after.Ctim != st.Ctim || after.Size != st.Size || after.Mtim != st.Mtim {
		return nil, bad
	}
	return b, nil
}
