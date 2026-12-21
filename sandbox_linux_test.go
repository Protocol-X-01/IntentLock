//go:build linux && (amd64 || arm64)

// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func checked(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func TestSandboxLimits(t *testing.T) {
	d := t.TempDir()
	good := map[string]string{"cgroup.stat": "nr_descendants 0", "memory.max": "402653184", "memory.swap.max": "0", "pids.max": "64", "cpu.max": "100000 100000", "cgroup.procs": strconv.Itoa(os.Getpid())}
	set := func(k, v string) { checked(t, os.WriteFile(filepath.Join(d, k), []byte(v+"\n"), 0600)) }
	for k, v := range good {
		set(k, v)
	}
	checked(t, checkScope(d))
	for k, vals := range map[string][]string{"cgroup.stat": {"nr_descendants 1", ""}, "memory.max": {"402653185", "max", "0"}, "memory.swap.max": {"1", ""}, "pids.max": {"65", "max"}, "cpu.max": {"max 10000", "20000 10000", "0 0", "1000", "1 x"}, "cgroup.procs": {good["cgroup.procs"] + "\n2", ""}} {
		for _, v := range vals {
			set(k, v)
			if checkScope(d) == nil {
				t.Fatalf("accepted %s %q", k, v)
			}
		}
		set(k, good[k])
	}
	f, e := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	checked(t, e)
	defer f.Close()
	if (sandboxEvent{}).log(f, "requested") != errAudit {
		t.Fatal("ignored failed audit")
	}
	var tr transfers
	defer tr.close()
	_, e = tr.add([]byte("sealed"))
	checked(t, e)
	if _, e = unix.Pwrite(int(tr.files[0].Fd()), []byte("x"), 0); e != unix.EPERM {
		t.Fatal(e)
	}
}
func TestSandboxSelection(t *testing.T) {
	rs := []record{{name: "a", tag: 'd'}, {name: "a/file", tag: 'x'}, {name: "ab", tag: 'f'}}
	for _, bad := range []string{"", "..", "a/../ab", "/a", "a/", "missing", "a//file", "a\x00"} {
		if _, e := selection(rs, bad); e == nil {
			t.Fatal(bad)
		}
	}
	r, e := selection(rs, "a")
	checked(t, e)
	if len(r) != 2 || r[1].name != "a/file" {
		t.Fatal(r)
	}
	dirs := make([]record, maxSelection+1)
	for i := range dirs {
		dirs[i].tag = 'd'
	}
	for _, over := range [][]record{dirs, make([]record, maxFiles+1), {{data: make([]byte, maxInput+1)}}, {{name: strings.Repeat("a", 4001)}}} {
		if _, e := selection(over, "."); e == nil {
			t.Fatal("selection overflow")
		}
	}
}
func TestSandboxLive(t *testing.T) {
	if os.Getenv("INTENTLOCK_SANDBOX_TEST") != "1" {
		t.Skip("make sandbox-test exercises real isolation")
	}
	base, e := os.Getwd()
	checked(t, e)
	store := t.TempDir()
	checked(t, os.Chmod(store, 0700))
	probe := base + "/bin/sandbox-probe"
	inspector := base + "/bin/intentlock-inspect"
	hash := func(p string) string { b, e := os.ReadFile(p); checked(t, e); return digest(b) }
	pin := hash(probe)
	snapshot := func(mode string) string {
		d := t.TempDir()
		checked(t, os.Mkdir(d+"/other", 0700))
		checked(t, os.WriteFile(d+"/mode", []byte(mode), 0700))
		checked(t, os.WriteFile(d+"/other/AGENTS.md", nil, 0600))
		checked(t, os.WriteFile(d+"/other/--bind $X", []byte("SECRET"), 0600))
		fd, e := openRoot(d)
		checked(t, e)
		defer unix.Close(fd)
		b, e := capture(fd)
		checked(t, e)
		id := digest(b)
		checked(t, os.WriteFile(store+"/"+id+".ils", b, 0400))
		return id
	}
	good := snapshot("ok")
	t.Run("unbounded", func(t *testing.T) {
		cmd := exec.Command("/usr/bin/systemd-run", "--user", "--scope", "--quiet", "--collect", "-p", "TasksMax=128", "--", base+"/bin/intentlock", "sandbox-scoped", store, good, probe, pin, "mode")
		var log bytes.Buffer
		cmd.Stderr = &log
		b, e := cmd.Output()
		if e == nil || len(b) != 0 || !strings.Contains(log.String(), errScope.Error()) {
			t.Fatalf("%v %s", e, log.String())
		}
	})
	t.Run("audit", func(t *testing.T) {
		cmd := exec.Command(base+"/bin/intentlock", "sandbox", store, good, probe, pin, "mode")
		f, e := os.OpenFile("/dev/full", os.O_WRONLY, 0)
		checked(t, e)
		defer f.Close()
		cmd.Stderr = f
		b, e := cmd.Output()
		if e == nil || len(b) != 0 {
			t.Fatal("failed audit released data")
		}
	})
	type result struct {
		sandboxEvent
		Trust, Text string
	}
	runJob := func(t *testing.T, id, path, sha, name, want string) result {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 16*time.Second)
		defer cancel()
		runner := base + "/bin/intentlock"
		if os.Getenv("INTENTLOCK_RACE_RUNNER") == "1" {
			runner += "-race"
		}
		cmd := exec.CommandContext(ctx, runner, "sandbox", store, id, path, sha, name)
		cmd.Env = append(os.Environ(), "SENTINEL=SECRET")
		var log bytes.Buffer
		cmd.Stderr = &log
		b, e := cmd.Output()
		if strings.Contains(log.String(), "SECRET") || bytes.Contains(b, []byte("SECRET")) {
			t.Fatal("raw content leak")
		}
		if want != "" {
			if e == nil || len(b) != 0 || !strings.Contains(log.String(), want) || !strings.Contains(log.String(), `"stage":"denied"`) {
				t.Fatalf("%v stdout=%d log=%s", e, len(b), log.String())
			}
			return result{}
		}
		if e != nil {
			t.Fatalf("%v %s", e, log.String())
		}
		var r result
		checked(t, json.Unmarshal(b, &r))
		if len(r.ID) != 32 || r.Trust != "untrusted" || r.Analyzer != sha || r.Snapshot != id || r.Selection != digest([]byte(name)) || bytes.ContainsAny(b, "\x1b\u202e") || bytes.Count(b, []byte("\n")) != 1 {
			t.Fatal("unsafe result")
		}
		dec := json.NewDecoder(&log)
		for _, stage := range []string{"requested", "verified_launch", "cleaned_release"} {
			var ev struct {
				sandboxEvent
				Stage string
			}
			checked(t, dec.Decode(&ev))
			if ev.ID != r.ID || ev.Stage != stage {
				t.Fatal(ev)
			}
		}
		return r
	}
	t.Run("concurrent", func(t *testing.T) {
		var jobs sync.Map
		for i := 0; i < 6; i++ {
			t.Run(fmt.Sprint(i), func(t *testing.T) {
				t.Parallel()
				r := runJob(t, good, probe, pin, "mode", "")
				if _, loaded := jobs.LoadOrStore(r.ID, true); loaded || r.Text != "isolated" || r.Files != 1 || r.Bytes != 2 {
					t.Fatal(r)
				}
			})
		}
	})
	t.Run("capacity", func(t *testing.T) {
		d := t.TempDir()
		for i := 0; i < maxFiles; i++ {
			checked(t, os.WriteFile(fmt.Sprintf("%s/%04d", d, i), make([]byte, maxInput/maxFiles), 0600))
		}
		fd, e := openRoot(d)
		checked(t, e)
		defer unix.Close(fd)
		b, e := capture(fd)
		checked(t, e)
		id := digest(b)
		checked(t, os.WriteFile(store+"/"+id+".ils", b, 0400))
		r := runJob(t, id, inspector, hash(inspector), ".", "")
		if r.Files != maxFiles || r.Bytes != maxInput {
			t.Fatal("capacity")
		}
	})
	for _, name := range []string{"other", "other/AGENTS.md", "."} {
		r := runJob(t, good, inspector, hash(inspector), name, "")
		if !strings.Contains(r.Text, "review_configuration") || r.Files != map[string]int{"other": 2, "other/AGENTS.md": 1, ".": 3}[name] {
			t.Fatal(r)
		}
	}
	if r := runJob(t, snapshot("text"), probe, pin, "mode", ""); r.Text != "\x1b\u202e\n" {
		t.Fatal(r)
	}
	for mode, fail := range map[string]string{"noise": errLimit.Error(), "binary": "invalid analyzer output", "nul": "invalid analyzer output", "fail": errRun.Error(), "slow": errDeadline.Error()} {
		t.Run(mode, func(t *testing.T) { runJob(t, snapshot(mode), probe, pin, "mode", fail) })
	}
	runJob(t, good, probe, good, "mode", errWorker.Error())
	runJob(t, good, probe, pin, "missing", errSelection.Error())
	link := t.TempDir() + "/link"
	checked(t, os.Symlink(probe, link))
	runJob(t, good, link, pin, "mode", errWorker.Error())
	runJob(t, good, "/usr/bin/true", hash("/usr/bin/true"), "mode", errWorker.Error())
	broken := []byte("bad")
	checked(t, os.WriteFile(store+"/"+digest(broken)+".ils", broken, 0400))
	runJob(t, digest(broken), probe, pin, "mode", badArchive.Error())
	file := store + "/" + good + ".ils"
	checked(t, os.Chmod(file, 0600))
	checked(t, os.WriteFile(file, broken, 0600))
	checked(t, os.Chmod(file, 0400))
	runJob(t, good, probe, pin, "mode", "digest mismatch")
}
