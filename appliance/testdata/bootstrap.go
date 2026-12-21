// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/google/go-sev-guest/abi"
	"golang.org/x/sys/unix"
)

type bootPolicy struct{ Provisioner, Witness string }
type bundle struct{ Auth, AKAuth, Storage, Policy, Shield []byte }
type imageApproval struct {
	Manifest string
	Target   Guest
	Expires  int64
}
type signedApproval struct {
	Plan      imageApproval
	Signature []byte
}

func approved(raw []byte, manifest, reviewer string, now int64) (Guest, error) {
	return approvedMode(raw, manifest, reviewer, now, false)
}

func approvedMode(raw []byte, manifest, reviewer string, now int64, inventory bool) (Guest, error) {
	var signed signedApproval
	if !nonzero(manifest) || !nonzero(reviewer) || !canonical(raw, &signed) ||
		signed.Plan.Manifest != manifest || signed.Plan.Expires <= now || signed.Plan.Expires-now > 86400 {
		return Guest{}, errClosed
	}
	domain := "appliance-approval"
	target := signed.Plan.Target
	if inventory {
		if target.Instance != "" {
			return Guest{}, errClosed
		}
		// Other fields are mandatory even when the report supplies the instance pin.
		target.Instance = hash(nil)
		domain = "appliance-inventory"
	}
	if !target.valid() || !ed25519.Verify(unhex(reviewer), message(domain, signed.Plan), signed.Signature) {
		return Guest{}, errClosed
	}
	return signed.Plan.Target, nil
}

func verifyInventory(target Guest, raw []byte, data [64]byte, verify func(Guest, []byte, [64]byte) bool) (Guest, error) {
	if target.Instance != "" || len(raw) != abi.ReportSize || abi.ValidateReportFormat(raw) != nil {
		return Guest{}, errClosed
	}
	report, e := abi.ReportToProto(raw)
	if e != nil {
		return Guest{}, errClosed
	}
	target.Instance = hex.EncodeToString(report.ReportId)
	if !target.valid() || checkLaunch(target, raw, data, verify) != nil {
		return Guest{}, errClosed
	}
	return target, nil
}

func (b *bundle) clear() {
	for _, value := range [][]byte{b.Auth, b.AKAuth, b.Storage, b.Policy, b.Shield} {
		clear(value)
	}
}

func (b bundle) valid(witness string) bool {
	var council Council
	if len(b.Auth) != 64 || len(b.AKAuth) != 32 || len(b.Storage) != 32 ||
		len(b.Policy) > 16384 || len(b.Shield) > 65536 ||
		!canonical(b.Policy, &council) || !council.valid() || !council.hardwareValid() ||
		!council.platformsValid() || hash(b.Shield) != council.Shield {
		return false
	}
	var shield Shield
	if !canonical(b.Shield, &shield) {
		return false
	}
	_, inCouncil := council.platform(witness)
	_, err := shield.guest(witness)
	if !inCouncil || err != nil {
		return false
	}
	seen := map[string]bool{}
	for _, secret := range [][]byte{b.Auth[:32], b.Auth[32:], b.AKAuth, b.Storage} {
		k := hash(secret)
		if k == hash(make([]byte, 32)) || seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}

func stage(path string, b bundle) error {
	files := map[string][]byte{"auth": b.Auth, "ak.auth": b.AKAuth, "storage.key": b.Storage, "policy": b.Policy, "shield": b.Shield}
	for name, value := range files {
		f, e := os.OpenFile(filepath.Join(path, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		_, e = f.Write(value)
		closeErr := f.Close()
		if e != nil || closeErr != nil {
			return errClosed
		}
	}
	return nil
}

var errLaunchMismatch = errors.New("authenticated SNP launch measurement mismatch")

// A different measurement is evidence only after authenticating the report and
// checking the other pinned attributes against the current session.
func checkLaunch(target Guest, raw []byte, data [64]byte, verify func(Guest, []byte, [64]byte) bool) error {
	if len(raw) != abi.ReportSize || abi.ValidateReportFormat(raw) != nil {
		return errClosed
	}
	report, e := abi.ReportToProto(raw)
	if e != nil {
		return errClosed
	}
	presented := target
	presented.Launch = hex.EncodeToString(report.Measurement)
	if !verify(presented, raw, data) {
		return errClosed
	}
	if presented.Launch != target.Launch {
		return errLaunchMismatch
	}
	return nil
}

// Trusted-side command. Only the connector receives TLS ciphertext.
func release(args []string, mode string) error {
	inventory := mode == "inventory"
	if len(args) != 5 || !absolute(args[0]) {
		return errClosed
	}
	raw, e := readPrivate(args[1], 8192)
	if e != nil {
		return e
	}
	target, e := approvedMode(raw, args[2], args[3], time.Now().Unix(), inventory)
	if e != nil {
		return e
	}
	var key ed25519.PrivateKey
	provisioner := args[4]
	if !inventory {
		seed, e := readPrivate(args[4], 32)
		if e != nil || len(seed) != 32 {
			return errClosed
		}
		defer clear(seed)
		key = ed25519.NewKeyFromSeed(seed)
		defer clear(key)
		provisioner = hexKey(key)
	}
	if !nonzero(provisioner) || provisioner == args[3] {
		return errClosed
	}
	policy := bootPolicy{provisioner, target.Witness}
	var payload []byte
	if mode == "release" {
		payload, e = io.ReadAll(io.LimitReader(os.Stdin, 128<<10))
		defer clear(payload)
		var b bundle
		defer b.clear()
		if e != nil || len(payload) >= 128<<10 || !canonical(payload, &b) || !b.valid(target.Witness) || !targetMatches(b.Shield, target) {
			return errClosed
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0])
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.SysProcAttr = &unix.SysProcAttr{Setpgid: true}
	input, e := cmd.StdinPipe()
	if e != nil {
		return e
	}
	output, e := cmd.StdoutPipe()
	if e != nil {
		input.Close()
		return e
	}
	defer input.Close()
	defer output.Close()
	if e = cmd.Start(); e != nil {
		return e
	}
	stop := context.AfterFunc(ctx, func() { input.Close(); output.Close(); unix.Kill(-cmd.Process.Pid, unix.SIGKILL) })
	defer stop()
	var attestationErr error
	var observed Guest
	reply, e := clientExchange(duplex{output, input}, target, digestJSON(policy), key, payload,
		func(g Guest, raw []byte, data [64]byte) bool {
			if inventory {
				observed, attestationErr = verifyInventory(g, raw, data, verifyHardware)
				return false // Inventory ends before the client writes the provisioning frame.
			}
			attestationErr = checkLaunch(g, raw, data, verifyHardware)
			return attestationErr == nil && mode == "release"
		})
	input.Close()
	output.Close()
	if e != nil {
		unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
	}
	wait := cmd.Wait()
	if inventory && ctx.Err() == nil && observed.Instance != "" && attestationErr == nil {
		return json.NewEncoder(os.Stdout).Encode(observed)
	}
	if ctx.Err() == nil && attestationErr == errLaunchMismatch {
		return errLaunchMismatch
	}
	if e != nil || wait != nil || ctx.Err() != nil || string(reply) != "staged" {
		return errClosed
	}
	return nil
}

func hexKey(key ed25519.PrivateKey) string {
	return hex.EncodeToString(key.Public().(ed25519.PublicKey))
}

func targetMatches(data []byte, target Guest) bool {
	var shield Shield
	if !canonical(data, &shield) {
		return false
	}
	enrolled, e := shield.guest(target.Witness)
	return e == nil && enrolled == target
}

func provision(conn net.Conn, policy bootPolicy, report func([64]byte) ([]byte, error), install func(bundle) error) error {
	return serverExchange(conn, Shield{Roles: map[string]string{"provision": policy.Provisioner}},
		digestJSON(policy), policy.Witness, report, func(_ string, payload []byte) ([]byte, error) {
			var b bundle
			defer b.clear()
			if !canonical(payload, &b) || !b.valid(policy.Witness) {
				return nil, errClosed
			}
			if e := install(b); e != nil {
				return nil, e
			}
			return []byte("staged"), nil
		})
}

func stageAndSeal(b bundle) error {
	if e := stage("/keys", b); e != nil {
		return e
	}
	if e := unix.Mount("", "/keys", "", unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); e != nil {
		return e
	}
	if !guestSecrets() {
		return errClosed
	}
	return nil
}

func bootstrap(port *os.File, policy bootPolicy) (bool, error) {
	attempted := false
	err := provision(duplex{port, port}, policy, hardwareReport, func(b bundle) error {
		attempted = true
		return installWitness(b, policy.Witness, func(g Guest) bool {
			return g.IDKey != "" && g.AuthorKey != ""
		}, nil)
	})
	return attempted, err
}

func installWitness(b bundle, witness string, permits func(Guest) bool, check func(*device) error) (failure error) {
	if !b.valid(witness) {
		return errClosed
	}
	var c Council
	var s Shield
	if !canonical(b.Policy, &c) || !canonical(b.Shield, &s) {
		return errClosed
	}
	target, e := s.guest(witness)
	if e != nil || !permits(target) {
		return errClosed
	}
	defer func() {
		if failure != nil {
			_ = unix.Unmount("/keys", 0)
		}
	}()
	if e := stageAndSeal(b); e != nil {
		return e
	}
	if _, e := c.shield("/keys/shield"); e != nil {
		return e
	}
	var device device
	defer device.close()
	if e := device.open("/state", guestMode); e != nil {
		return e
	}
	if device.pub != witness {
		return errClosed
	}
	if e := device.bind(c); e != nil {
		return e
	}
	if check != nil {
		return check(&device)
	}
	return nil
}

func decodeBootPolicy() (bootPolicy, error) {
	data, e := os.ReadFile("/boot-policy.json")
	var p bootPolicy
	if e != nil || len(data) > 512 || !canonical(data, &p) || !nonzero(p.Provisioner) || parsePoint(p.Witness) == nil {
		return p, errClosed
	}
	return p, nil
}
