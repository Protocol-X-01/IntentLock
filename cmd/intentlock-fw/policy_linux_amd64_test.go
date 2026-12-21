// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const header = "intentlock-egress-v1\n"
const sample = "docs https://docs.example.com/manual 93.184.216.34 -\n"

func TestAddressClasses(t *testing.T) {
	for _, s := range strings.Fields(`0.0.0.0 10.1.2.3 127.0.0.1 127.255.255.255 100.64.0.1 100.127.255.255 169.254.169.254 168.63.129.16 172.16.0.0 172.31.255.255 192.168.1.10 192.0.0.1 192.0.2.32 198.19.2.3 198.51.100.1 203.0.113.1 224.0.0.1 240.0.0.1 255.255.255.255 :: ::1 ::ffff:127.0.0.1 ::ffff:8.8.8.8 64:ff9b::1 fe80::1 fe80::1%eth0 fc00::1 fd00::1 ff00::1 2001::1 2001:db8::1 2002::1 3fff::1 2606:4700::1%eth0`) {
		if public(netip.MustParseAddr(s)) {
			t.Errorf("allowed %s", s)
		}
	}
	for _, s := range []string{"93.184.216.34", "2606:4700:4700::1111"} {
		if !public(netip.MustParseAddr(s)) {
			t.Error(s)
		}
	}
}
func TestStrictPolicy(t *testing.T) {
	for _, s := range []string{header, header + sample, header + sample + "news https://docs.example.com/ 2606:4700:4700::1111 " + strings.Repeat("a", 64) + "\n"} {
		if _, e := parsePolicy([]byte(s)); e != nil {
			t.Fatal(e)
		}
	}
	for _, bad := range []string{"", sample, header + sample + sample, header + strings.TrimSpace(sample), header + sample + "#" + strings.Repeat("x", maxPolicy) + "\n", header + sample + "ignored\n", header + sample + "id https://site.example/ 8.8.8.8 abc\n"} {
		if _, e := parsePolicy([]byte(bad)); e == nil {
			t.Error("accepted malformed policy")
		}
	}
	for _, url := range strings.Fields(`http://x.example/ https://*.example/ https://localhost/ https://sub.localhost/ https://localhost.local/ https://127.1/ https://[::1]/ https://x.example:443/ https://x.example./ https://x.example https://user@x.example/ https://x.example/a?data https://x.example/a#frag https://x.example/%2e%2e https://x.example/../b https://x.example/./a https://x.example//foo https://x.example/a\b https://x.example:8443/ https://x.example/é https://xn--aa.example/ https://-foo.example/ https://a..example/`) {
		if _, _, ok := parseRule("x " + url + " 8.8.8.8 -"); ok {
			t.Error(url)
		}
	}
}
func FuzzRules(f *testing.F) {
	f.Add(strings.TrimSpace(sample))
	f.Add("x https://x.com/a 127.0.0.1 -")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > maxPolicy {
			return
		}
		id, r, ok := parseRule(s)
		if ok {
			if !public(r.ip) || id+" https://"+r.host+r.path+" "+r.ip.String()+" "+r.spki != s {
				t.Fatal("noncanonical")
			}
			if strings.ContainsAny(r.host+r.path, "@?#%:\\ \n\t") {
				t.Fatal("delimiter")
			}
		}
	})
}
func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func policyFile(t *testing.T) string {
	t.Helper()
	p := t.TempDir() + "/policy"
	must(t, os.Chmod(filepath.Dir(p), 0700))
	must(t, os.WriteFile(p, []byte(header+sample), 0600))
	return p
}

type broken struct{}

func (broken) Write([]byte) (int, error) { return 0, errors.New("unavailable") }
func TestAuditAndDeny(t *testing.T) {
	p := policyFile(t)
	for _, args := range [][]string{nil, {"check"}, {"fetch", p, "secret\n123"}, {"fetch", p, "docs", "extra"}, {"run", p, "docs", "/missing"}, {"offline", "/dev/null"}, {"other", p}} {
		var out, log bytes.Buffer
		if run(context.Background(), args, &out, &log) == 0 || out.Len() != 0 {
			t.Fatal("release on denial")
		}
		var ev event
		if json.Unmarshal(log.Bytes(), &ev) != nil || ev.Request == "" || strings.Contains(log.String(), "secret") {
			t.Fatal(log.String())
		}
	}
	var out bytes.Buffer
	if run(context.Background(), []string{"check", p}, &out, broken{}) == 0 || out.Len() != 0 {
		t.Fatal("released without audit")
	}
	if run(context.Background(), []string{"check", p}, &out, io.Discard) != 0 || !strings.Contains(out.String(), hash([]byte(header+sample))) {
		t.Fatal("missing policy digest")
	}
	if run(context.Background(), []string{"check", p}, broken{}, io.Discard) == 0 {
		t.Fatal("ignored output failure")
	}
}
func TestPolicyOrigin(t *testing.T) {
	p := policyFile(t)
	if _, e := trustedFile(p, maxPolicy); e != nil {
		t.Fatal(e)
	}
	dir := filepath.Dir(p)
	must(t, unix.Mkfifo(dir+"/pipe", 0600))
	must(t, os.Symlink(p, dir+"/link"))
	must(t, os.Symlink(dir, dir+"/alias"))
	for _, f := range []string{"relative", dir + "/../file", dir + "/pipe", dir + "/link", dir + "/alias/policy", dir, "/dev/null"} {
		if _, e := trustedFile(f, maxPolicy); e == nil {
			t.Fatal(f)
		}
	}
	must(t, os.Chmod(p, 0660))
	if _, e := trustedFile(p, maxPolicy); e == nil {
		t.Fatal("writable")
	}
	must(t, os.Chmod(p, 0600))
	must(t, os.Link(p, p+".copy"))
	if _, e := trustedFile(p, maxPolicy); e == nil {
		t.Fatal("hardlink")
	}
}
func probe(t *testing.T) string {
	t.Helper()
	p := t.TempDir() + "/probe"
	must(t, os.Chmod(filepath.Dir(p), 0700))
	c := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", p, "./testdata/probe")
	c.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, e := c.CombinedOutput(); e != nil {
		t.Fatalf("%v %s", e, b)
	}
	must(t, os.Chmod(p, 0500))
	return p
}
func TestWorker(t *testing.T) {
	p := probe(t)
	t.Setenv("INTENTLOCK_PRIVATE_FIXTURE", "hidden")
	var out, log bytes.Buffer
	if run(context.Background(), []string{"offline", p}, &out, &log) != 0 || !strings.Contains(out.String(), "isolated:0") {
		t.Fatal(log.String())
	}
	b, e := os.ReadFile(p)
	must(t, e)
	for _, s := range []string{"slow", "overflow"} {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		result, e := worker(ctx, b, envelope("", []byte(s)))
		cancel()
		if e == nil || len(result) != 0 {
			t.Fatal("worker fail open")
		}
	}
	if _, e := worker(context.Background(), []byte("bad"), nil); e == nil {
		t.Fatal("invalid executable")
	}
}
func TestEscaping(t *testing.T) {
	raw := []byte("hi\n\u202e\x1b😀\x7f<script>")
	b := envelope("x", raw)
	for _, c := range b[:len(b)-1] {
		if c < 32 || c >= 127 {
			t.Fatal("unsafe terminal byte")
		}
	}
	var r result
	must(t, json.Unmarshal(b, &r))
	if r.Trust != "untrusted" || r.Text != string(raw) {
		t.Fatal("unexpected envelope")
	}
}
