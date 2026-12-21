// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAzureEndpoints(t *testing.T) {
	for _, scenario := range []struct {
		address, peer string
		valid         bool
	}{
		{"10.71.0.4/24", "10.71.0.5:7443", true},
		{"10.71.0.4/24", "10.72.0.5:7443", false},
		{"10.71.0.4/24", "10.71.0.255:7443", false},
		{"10.71.0.4/24", "10.71.0.0:7443", false},
		{"10.71.0.0/24", "10.71.0.5:7443", false},
		{"10.71.0.4/24", "10.71.0.4:7443", false},
		{"10.71.0.4/24", "10.71.0.5:0", false},
		{"10.71.0.4/32", "10.71.0.5:7443", false},
		{"169.254.1.4/24", "169.254.1.5:7443", false},
		{"198.51.100.4/24", "198.51.100.5:7443", false},
	} {
		_, _, err := (azureBootPolicy{Address: scenario.address, Provisioner: scenario.peer}).endpoints()
		if (err == nil) != scenario.valid {
			t.Fatalf("%s %s: %v", scenario.address, scenario.peer, err)
		}
	}
}

func TestAzureNICAndLedgerSelection(t *testing.T) {
	sys := t.TempDir()
	addDriver := func(name, driver string) {
		t.Helper()
		dir := filepath.Join(sys, name, "device")
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.Symlink("../../drivers/"+driver, filepath.Join(dir, "driver")); e != nil {
			t.Fatal(e)
		}
	}
	addDriver("ignored", "virtio_net")
	addDriver("primary", "hv_netvsc")
	if name := azureNIC(sys); name != "primary" {
		t.Fatalf("wrong NIC %q", name)
	}
	addDriver("second", "hv_netvsc")
	if name := azureNIC(sys); name != "" {
		t.Fatal("ambiguous driver accepted")
	}

	const uuid = "13f061da-22b1-4b91-83fa-989cc7b9a4c2"
	sys = t.TempDir()
	add := func(name, id string, partition bool) {
		t.Helper()
		dir := filepath.Join(sys, name)
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
		for path, value := range map[string]string{"uevent": "DEVTYPE=partition\nPARTUUID=" + id + "\n", "dev": "8:17\n"} {
			if e := os.WriteFile(filepath.Join(dir, path), []byte(value), 0600); e != nil {
				t.Fatal(e)
			}
		}
		if partition {
			if e := os.WriteFile(filepath.Join(dir, "partition"), []byte("1\n"), 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	add("sda", uuid, false)
	add("sda1", "other", true)
	add("sdb1", uuid, true)
	if name, num := ledgerPartition(sys, uuid); name != "sdb1" || num != "8:17" {
		t.Fatalf("wrong ledger %s %s", name, num)
	}
	add("sdc1", uuid, true)
	if name, _ := ledgerPartition(sys, uuid); name != "" {
		t.Fatal("duplicate ledger identity accepted")
	}
}

func TestAzureEnrollmentIsExplicit(t *testing.T) {
	azure := sampleGuest(t)
	azure.AzureEnrollment = strings.Repeat("ab", 32)
	azure.IDKey, azure.AuthorKey = "", ""
	azure.MinSVN, azure.MinTCB, azure.MinBuild, azure.MinVersion = 0, 0, 0, 0
	if !azure.valid() {
		t.Fatal("explicit Azure enrollment rejected")
	}
	mixed := azure
	mixed.AuthorKey = strings.Repeat("02", 48)
	if mixed.valid() {
		t.Fatal("mixed native and Azure enrollment accepted")
	}
	noProvider := azure
	noProvider.AzureEnrollment = ""
	if noProvider.valid() {
		t.Fatal("author key missing without Azure enrollment")
	}
	if verifyHardware(azure, make([]byte, 1184), [64]byte{}) {
		t.Fatal("native verification accepted Azure enrollment")
	}
}

// Run only inside a newly created disposable network namespace.
func TestPrivateInterfaceConfiguration(t *testing.T) {
	if os.Getenv("IL_TEST_PRIVATE_NETNS") != "1" {
		t.Skip("requires an isolated network namespace")
	}
	local, _, err := (azureBootPolicy{Address: "10.71.0.4/24", Provisioner: "10.71.0.5:7443"}).endpoints()
	if err != nil {
		t.Fatal(err)
	}
	if err := configureAzureNIC("il-guest", local); err != nil {
		t.Fatal(err)
	}
	nic, err := net.InterfaceByName("il-guest")
	if err != nil {
		t.Fatal(err)
	}
	if nic.Flags&net.FlagUp == 0 {
		t.Fatal("private interface is down")
	}
	addresses, err := nic.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	correct := false
	for _, addr := range addresses {
		correct = correct || addr.String() == local.String()
	}
	if !correct {
		t.Fatal("private interface address and network mask were not applied")
	}
	routes, err := os.ReadFile("/proc/net/route")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(string(routes), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 1 && fields[1] == "00000000" {
			t.Fatal("guest installed a default route")
		}
	}
}
