// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	tpm "github.com/google/go-tpm/legacy/tpm2"
	"golang.org/x/sys/unix"
)

func deviceReady(path string, mode os.FileMode) bool {
	info, e := os.Lstat(path)
	return e == nil && info.Mode()&mode == mode
}

func swapsDisabled(proc string) bool {
	raw, err := os.ReadFile(filepath.Join(proc, "swaps"))
	if os.IsNotExist(err) {
		// The appliance kernel builds without CONFIG_SWAP, so it does not
		// register /proc/swaps. Require the kernel's mounted procfs.
		var fs unix.Statfs_t
		return unix.Statfs(proc, &fs) == nil && fs.Type == unix.PROC_SUPER_MAGIC
	}
	return err == nil && strings.Count(string(raw), "\n") == 1 &&
		strings.HasPrefix(string(raw), "Filename\t") && raw[len(raw)-1] == '\n'
}

func waitPort(name string) (*os.File, error) {
	until := time.Now().Add(45 * time.Second)
	for time.Now().Before(until) {
		if path := witnessPort(name); path != "" {
			f, e := os.OpenFile(path, os.O_RDWR, 0)
			if e == nil {
				return f, nil
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, errClosed
}

// Built-in drivers can finish probing after PID 1 starts.
func waitDevices(timeout time.Duration, ready func() bool) bool {
	deadline := time.Now().Add(timeout)
	for {
		if ready() {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func witnessDevicesReady() bool {
	return deviceReady("/dev/sev-guest", os.ModeCharDevice|os.ModeDevice) &&
		deviceReady("/dev/tpmrm0", os.ModeCharDevice|os.ModeDevice)
}

const provisionPort = "intentlock.provision"
const operationPort = "intentlock.witness"

func witnessPort(name string) string {
	const class = "/sys/class/virtio-ports"
	entries, e := os.ReadDir(class)
	if e != nil {
		return ""
	}
	var selected string
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "vport") {
			continue
		}
		label, e := os.ReadFile(filepath.Join(class, entry.Name(), "name"))
		if e != nil || strings.TrimSuffix(string(label), "\n") != name {
			continue
		}
		path := filepath.Join("/dev", entry.Name())
		if selected != "" || !deviceReady(path, os.ModeCharDevice|os.ModeDevice) {
			return ""
		}
		selected = path
	}
	return selected
}

func ioDevicesReady() bool {
	disk, e := os.Lstat("/dev/vda")
	return e == nil && disk.Mode()&os.ModeDevice != 0 && disk.Mode()&os.ModeCharDevice == 0 &&
		witnessPort(provisionPort) != "" && witnessPort(operationPort) != ""
}

func boot() error {
	if os.Getpid() != 1 {
		return errClosed
	}
	os.Clearenv()
	unix.Umask(0077)
	if unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}) != nil ||
		unix.Mount("devtmpfs", "/dev", "devtmpfs", unix.MS_NOSUID|unix.MS_NOEXEC, "") != nil {
		return errClosed
	}
	console, e := os.OpenFile("/dev/console", os.O_WRONLY, 0)
	if e != nil {
		return e
	}
	defer console.Close()
	if unix.Mount("proc", "/proc", "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "") != nil {
		return errClosed
	}
	if unix.Mount("sysfs", "/sys", "sysfs", unix.MS_RDONLY|unix.MS_NODEV|unix.MS_NOSUID|unix.MS_NOEXEC, "") != nil {
		return errClosed
	}
	if unix.Mount("", "/", "", unix.MS_REMOUNT|unix.MS_RDONLY, "") != nil {
		return errClosed
	}
	fmt.Fprintln(console, "intentlock: immutable initramfs ready")
	tpmPath := "/dev/tpmrm0"
	_ = waitDevices(5*time.Second, func() bool { return witnessDevicesReady() })
	if ioDevicesReady() {
		fmt.Fprintln(console, "intentlock: witness ports and ledger disk present")
	}
	if !deviceReady(tpmPath, os.ModeCharDevice|os.ModeDevice) {
		fmt.Fprintln(console, "intentlock: confidential devices unavailable")
		return errClosed
	}
	if e = measureSigner(console); e != nil {
		fmt.Fprintln(console, "intentlock: signer measurement unavailable")
		return e
	}
	fmt.Fprintln(console, "intentlock: signer SHA-256 IMA event and PCR extension verified")
	return bootConfigured(console)
}

func bootConfigured(console io.Writer) error {
	policy, e := decodeBootPolicy()
	if e != nil {
		return e
	}
	return bootVirtio(console, policy)
}

func bootVirtio(console io.Writer, policy bootPolicy) error {
	if !witnessDevicesReady() {
		fmt.Fprintln(console, "intentlock: confidential devices unavailable")
		return errClosed
	}
	if unix.Mount("tmpfs", "/keys", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=512k,mode=0700") != nil {
		return errClosed
	}
	if !swapsDisabled("/proc") {
		return errClosed
	}
	if !waitDevices(10*time.Second, ioDevicesReady) ||
		unix.Mount("/dev/vda", "/state", "ext4", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "errors=remount-ro") != nil {
		return errClosed
	}
	if e := unix.Chmod("/state", 0700); e != nil {
		return e
	}
	// An authenticated inventory client disconnects before the provisioning frame.
	// A session that reached credential staging can only be recovered by reboot.
	for {
		port, e := waitPort(provisionPort)
		if e != nil {
			return e
		}
		timeout := time.AfterFunc(60*time.Second, func() { port.Close() })
		attempted, e := bootstrap(port, policy)
		timeout.Stop()
		port.Close()
		if e == nil {
			break
		}
		if attempted {
			return e
		}
		time.Sleep(100 * time.Millisecond)
	}
	for {
		channel, e := waitPort(operationPort)
		if e != nil {
			return e
		}
		cmd := exec.Command("/signer", "guest", "/state")
		cmd.Env = []string{"GOMAXPROCS=2"}
		cmd.Stdin = channel
		cmd.Stdout = channel
		_ = cmd.Run()
		channel.Close()
		time.Sleep(100 * time.Millisecond)
	}
}

func measureSigner(console io.Writer) error {
	device, e := tpm.OpenTPM("/dev/tpmrm0")
	if e != nil {
		return e
	}
	defer device.Close()
	// Console output is diagnostic. The provisioner still requires a signed quote.
	if bootPCR, err := tpm.ReadPCR(device, 11, tpm.AlgSHA256); err == nil && len(bootPCR) == sha256.Size {
		fmt.Fprintf(console, "intentlock: boot SHA-256 PCR 11 %x\n", bootPCR)
	}
	previous, e := tpm.ReadPCR(device, 10, tpm.AlgSHA256)
	if e != nil || len(previous) != sha256.Size {
		return errClosed
	}
	if e := unix.Mount("securityfs", "/security", "securityfs", unix.MS_NODEV|unix.MS_NOSUID|unix.MS_NOEXEC, ""); e != nil {
		return e
	}
	defer unix.Unmount("/security", 0)
	for _, path := range []string{"/security/integrity/ima/policy", "/security/ima/policy"} {
		policy, e := os.OpenFile(path, os.O_WRONLY, 0)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return e
		}
		_, writeErr := policy.WriteString("measure func=BPRM_CHECK\n")
		closeErr := policy.Close()
		if writeErr != nil || closeErr != nil {
			return errClosed
		}
		// Measure the exact signer inode before binding the TPM signing policy.
		cmd := exec.Command("/signer", "measure-self")
		cmd.Env = []string{"GOMAXPROCS=2"}
		if e := cmd.Run(); e != nil {
			return e
		}
		binary, e := os.ReadFile("/signer")
		if e != nil {
			return e
		}
		events, e := os.Open(filepath.Join(filepath.Dir(path), "ascii_runtime_measurements_sha256"))
		if e != nil {
			return e
		}
		defer events.Close()
		digest := hash(binary)
		if e = confirmSignerEvent(events, digest); e != nil {
			return e
		}
		current, e := tpm.ReadPCR(device, 10, tpm.AlgSHA256)
		if e != nil || !matchesSignerExtend(previous, current, digest) {
			return errClosed
		}
		return nil
	}
	return errClosed
}

// Keep the observed signer event consistent with the broker's IMA reference format.
func confirmSignerEvent(events io.Reader, digest string) error {
	scanner := bufio.NewScanner(io.LimitReader(events, 1<<20))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 5 && fields[0] == "10" && fields[1] == imaDigest(digest) &&
			fields[2] == "ima-ng" && fields[3] == "sha256:"+digest && fields[4] == "/signer" {
			return nil
		}
	}
	return errClosed
}

func matchesSignerExtend(previous, current []byte, digest string) bool {
	if len(previous) != sha256.Size || len(current) != sha256.Size || !nonzero(digest) {
		return false
	}
	expected := sha256.Sum256(append(bytes.Clone(previous), unhex(imaDigest(digest))...))
	return bytes.Equal(current, expected[:])
}
