// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
	"golang.org/x/sys/unix"

	"intentlock/azure-evidence/enrollment"
	azureprovision "intentlock/azure-evidence/provision"
)

type azureBootPolicy struct {
	Address, Provisioner, ServerName, Ledger, Reviewer, Operator, OperationPort string
	Certificate                                                                 []byte
	LabDiagnostics                                                              bool `json:",omitempty"`
}

func (g Guest) azureBound() bool {
	return g.AzureEnrollment != "" || g.AzureContinuity != ""
}

func azureIdentity(g Guest) bool {
	bound := (nonzero(g.AzureEnrollment) && g.AzureContinuity == "") ||
		(g.AzureEnrollment == "" && nonzero(g.AzureContinuity))
	return bound && parsePoint(g.Witness) != nil &&
		(g.Product == "Milan" || g.Product == "Genoa" || g.Product == "Turin") &&
		exactBytes(g.Chip, 64) && exactBytes(g.Instance, 32) && exactBytes(g.Launch, 48) &&
		nonzero(g.VCEK) && g.IDKey == "" && g.AuthorKey == "" &&
		g.MinSVN == 0 && g.MinTCB == 0 && g.MinBuild == 0 && g.MinVersion == 0
}

func permitsAzureRelease(g Guest, plan azureprovision.Plan) bool {
	if !azureIdentity(g) {
		return false
	}
	if plan.Continuity == nil {
		return g.AzureEnrollment == plan.EnrollmentSHA256
	}
	return g.AzureContinuity == plan.Continuity.Enrollment && g.Instance == plan.Continuity.Instance
}

func (p azureBootPolicy) endpoints() (netip.Prefix, netip.AddrPort, error) {
	local, e := netip.ParsePrefix(p.Address)
	peer, err := netip.ParseAddrPort(p.Provisioner)
	if e != nil || err != nil || !local.Addr().Is4() || local.Bits() < 8 || local.Bits() > 30 ||
		!local.Addr().IsPrivate() || !local.Masked().Addr().IsPrivate() || !peer.Addr().Is4() ||
		!peer.Addr().IsPrivate() || !local.Contains(peer.Addr()) || peer.Addr() == local.Addr() ||
		peer.Port() == 0 || peer.Addr() == local.Masked().Addr() || local.Addr() == local.Masked().Addr() {
		return netip.Prefix{}, netip.AddrPort{}, errClosed
	}
	mask := net.CIDRMask(local.Bits(), 32)
	for _, addr := range []netip.Addr{local.Addr(), peer.Addr()} {
		ip := addr.As4()
		broadcast := true
		for i, b := range ip {
			broadcast = broadcast && b|mask[i] == 255
		}
		if broadcast {
			return netip.Prefix{}, netip.AddrPort{}, errClosed
		}
	}
	return local, peer, nil
}

func azureNIC(root string) string {
	entries, e := os.ReadDir(root)
	if e != nil {
		return ""
	}
	var name string
	for _, entry := range entries {
		driver, e := os.Readlink(filepath.Join(root, entry.Name(), "device", "driver"))
		if e != nil || filepath.Base(driver) != "hv_netvsc" {
			continue
		}
		if name != "" {
			return ""
		}
		name = entry.Name()
	}
	return name
}

func configureAzureNIC(name string, local netip.Prefix) error {
	fd, e := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	req, e := unix.NewIfreq(name)
	if e != nil {
		return e
	}
	if e = req.SetInet4Addr(local.Addr().AsSlice()); e != nil {
		return e
	}
	if e = unix.IoctlIfreq(fd, unix.SIOCSIFADDR, req); e != nil {
		return e
	}
	if e = req.SetInet4Addr(net.CIDRMask(local.Bits(), 32)); e != nil {
		return e
	}
	if e = unix.IoctlIfreq(fd, unix.SIOCSIFNETMASK, req); e != nil {
		return e
	}
	if e = unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, req); e != nil {
		return e
	}
	req.SetUint16(req.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, req)
}

func validLedgerUUID(uuid string) bool {
	if len(uuid) != 36 || uuid[8] != '-' || uuid[13] != '-' || uuid[18] != '-' || uuid[23] != '-' {
		return false
	}
	return exactBytes(strings.ReplaceAll(uuid, "-", ""), 16)
}

func ledgerPartition(root string, uuid string) (name, number string) {
	entries, e := os.ReadDir(root)
	if e != nil || !validLedgerUUID(uuid) {
		return "", ""
	}
	for _, entry := range entries {
		base := filepath.Join(root, entry.Name())
		// Match partitions only. The kernel exports the GPT ID in uevent.
		if _, e = os.Stat(filepath.Join(base, "partition")); e != nil {
			continue
		}
		data, e := os.ReadFile(filepath.Join(base, "uevent"))
		if e != nil || len(data) > 4096 {
			continue
		}
		match := false
		for line := range strings.SplitSeq(string(data), "\n") {
			if line == "PARTUUID="+uuid {
				match = true
			}
		}
		if !match {
			continue
		}
		if name != "" {
			return "", ""
		}
		dev, e := os.ReadFile(filepath.Join(base, "dev"))
		if e != nil {
			return "", ""
		}
		name, number = entry.Name(), strings.TrimSpace(string(dev))
	}
	return name, number
}

func azureLedger(uuid string) string {
	partition, number := ledgerPartition("/sys/class/block", uuid)
	if partition == "" {
		return ""
	}
	path := filepath.Join("/dev", partition)
	var st unix.Stat_t
	if unix.Lstat(path, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFBLK {
		return ""
	}
	actual := strconv.FormatUint(uint64(unix.Major(uint64(st.Rdev))), 10) + ":" +
		strconv.FormatUint(uint64(unix.Minor(uint64(st.Rdev))), 10)
	if actual != number {
		return ""
	}
	return path
}

func bootAzure(console io.Writer) error {
	raw, e := os.ReadFile("/azure-boot.json")
	var p azureBootPolicy
	if e != nil || len(raw) > 8192 || !canonical(raw, &p) || !nonzero(p.Reviewer) ||
		!validLedgerUUID(p.Ledger) || p.ServerName == "" {
		return errClosed
	}
	if p.LabDiagnostics {
		writeAzureBootDiagnostics(console)
	}
	local, peer, e := p.endpoints()
	if e != nil {
		return e
	}
	operation, operator, e := p.operationEndpoint(local)
	if e != nil {
		return e
	}
	certificate, e := x509.ParseCertificate(p.Certificate)
	if e != nil {
		return e
	}
	var nic, ledger string
	if !waitDevices(20*time.Second, func() bool {
		nic = azureNIC("/sys/class/net")
		ledger = azureLedger(p.Ledger)
		return nic != "" && ledger != ""
	}) {
		if ledger != "" {
			fmt.Fprintln(console, "intentlock: enrolled Azure ledger detected")
		}
		fmt.Fprintln(console, "intentlock: Azure NIC or enrolled ledger unavailable")
		return errClosed
	}
	if e = configureAzureNIC(nic, local); e != nil {
		fmt.Fprintln(console, "intentlock: Azure NIC configuration refused")
		return e
	}
	if e = unix.Mount(ledger, "/state", "ext4", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "errors=remount-ro"); e != nil {
		fmt.Fprintln(console, "intentlock: Azure ledger mount refused")
		return e
	}
	if e = unix.Chmod("/state", 0700); e != nil {
		return e
	}
	if !swapsDisabled("/proc") {
		fmt.Fprintln(console, "intentlock: no-swap check refused")
		return errClosed
	}
	if e = unix.Mount("tmpfs", "/keys", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=512k,mode=0700"); e != nil {
		return e
	}
	defer unix.Unmount("/keys", 0)
	evidenceTPM, e := os.OpenFile("/dev/tpmrm0", os.O_RDWR|unix.O_NOFOLLOW, 0)
	if e != nil {
		fmt.Fprintln(console, "intentlock: Azure TPM unavailable for provisioning")
		return e
	}
	defer evidenceTPM.Close()
	fmt.Fprintln(console, "intentlock: Azure provisioning endpoint ready")
	evidenceContext, cancelEvidence := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancelEvidence()
	firstDial, cancelDial := context.WithTimeout(evidenceContext, 45*time.Second)
	dialContext := firstDial
	var witness string
	for {
		conn, err := dialProvisioner(dialContext, local, peer)
		cancelDial()
		dialContext = evidenceContext
		if err != nil {
			fmt.Fprintln(console, "intentlock: Azure provisioner unavailable")
			return err
		}
		witness, err = receiveAzure(evidenceContext, conn, certificate, p.ServerName, ed25519.PublicKey(unhex(p.Reviewer)), evidenceTPM)
		if errors.Is(err, azureprovision.ErrAuditOnly) {
			fmt.Fprintln(console, "intentlock: Azure attestation audit submitted")
			time.Sleep(250 * time.Millisecond)
			continue
		}
		if errors.Is(err, azureprovision.ErrInventoryOnly) {
			fmt.Fprintln(console, "intentlock: Azure enrollment inventory submitted")
			time.Sleep(250 * time.Millisecond)
			continue
		}
		if errors.Is(err, azureprovision.ErrWitnessEnrolled) {
			fmt.Fprintln(console, "intentlock: Azure witness TPM enrollment submitted")
			time.Sleep(250 * time.Millisecond)
			continue
		}
		if errors.Is(err, azureprovision.ErrLedgerRefused) {
			fmt.Fprintln(console, "intentlock: Azure ledger continuity refused")
			return err
		}
		if err != nil {
			fmt.Fprintln(console, "intentlock: Azure provisioning refused")
			return err
		}
		break
	}
	if witness == "" {
		return errClosed
	}
	evidenceTPM.Close()
	fmt.Fprintln(console, "intentlock: Azure witness credentials staged and TPM policy bound")
	return serveAzureOperations(console, operation, operator, witness)
}

func dialProvisioner(ctx context.Context, local netip.Prefix, peer netip.AddrPort) (net.Conn, error) {
	dial := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: local.Addr().AsSlice()}}
	for {
		conn, e := dial.DialContext(ctx, "tcp4", peer.String())
		if e == nil {
			return conn, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func receiveAzure(ctx context.Context, conn net.Conn, certificate *x509.Certificate, server string,
	reviewer ed25519.PublicKey, evidenceTPM *os.File) (witness string, err error) {
	// Closing this descriptor on expiry interrupts a stalled TPM read; the
	// witness uses its own TPM descriptor for binding, never the collector's.
	deadline, cancel := context.WithTimeout(ctx, azureprovision.SessionLimit)
	defer cancel()
	stop := context.AfterFunc(deadline, func() { _ = evidenceTPM.Close() })
	defer stop()
	err = azureprovision.Receive(deadline, conn, azureprovision.GuestOptions{
		Provisioner: certificate, ServerName: server, Reviewer: reviewer, TPM: transport.FromReadWriter(evidenceTPM),
		Enroll: func(ctx context.Context, authorization azureprovision.WitnessAuthorization, nonce [32]byte) (enrollment.AzureReceipt, error) {
			pcr, c, err := authorization.Decode()
			if err != nil || ctx.Err() != nil {
				return enrollment.AzureReceipt{}, errClosed
			}
			defer clear(c.Witness[:])
			defer clear(c.AK[:])
			defer clear(c.Ledger[:])
			return enrollment.EnrollAzure(evidenceTPM, pcr, nonce, c)
		},
		Stage: func(_ context.Context, plan azureprovision.Plan, raw []byte) error {
			var b bundle
			defer b.clear()
			if !canonical(raw, &b) {
				return errClosed
			}
			e := installWitness(b, plan.Witness, func(target Guest) bool {
				return permitsAzureRelease(target, plan)
			}, func(d *device) error {
				if checkAzureLedger(d, hash(b.Policy), plan.LedgerHead) != nil {
					return azureprovision.ErrLedgerRefused
				}
				return nil
			})
			if e == nil {
				witness = plan.Witness
			}
			return e
		},
	})
	return witness, err
}
