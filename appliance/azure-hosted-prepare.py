"""Verify the local Azure lab artifacts and write deployment parameters."""
# Copyright 2026 Protocol-X. See LICENSE.
import argparse
import base64
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys

from initramfs import read_entry

ROOT = Path(__file__).resolve().parent
TARGETS = {"approved": "one", "altered": "altered"}
PARAMETER_SCHEMA = "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#"


def read_json(path):
    with path.open("rb") as stream:
        raw = stream.read((128 << 10) + 1)
    if len(raw) > 128 << 10:
        raise ValueError(f"{path.name} exceeds the metadata size limit")
    return json.loads(raw, object_pairs_hook=unique_fields)


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON field")
    return result


def sha(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def artifact(path, expected):
    actual = sha(path)
    if actual != expected:
        raise ValueError(f"{path.name} does not match its pinned SHA-256")
    return {"File": str(path), "SHA256": actual, "Bytes": path.stat().st_size}


def embedded_boot(build, reference):
    manifest = build / "manifest.json"
    if sha(manifest) != reference["ApplianceManifestSHA256"]:
        raise ValueError("hosted boot configuration must come from the referenced initramfs")
    policy = read_entry(build / "guest.initrd", read_json(manifest)["guest.initrd"], "azure-boot.json", 8192)
    return json.loads(policy, object_pairs_hook=unique_fields)


def fixture_nics(template):
    nics = {}
    for resource in template["resources"]:
        if resource["type"] != "Microsoft.Network/networkInterfaces":
            continue
        props = resource["properties"]
        configurations = props["ipConfigurations"]
        if props["enableIPForwarding"] or len(configurations) != 1:
            raise ValueError("lab NIC must have one configuration and forwarding disabled")
        config = configurations[0]["properties"]
        nics[resource["name"]] = config
    if set(nics) != {"il-verifier-nic", "il-approved-nic", "il-altered-nic"}:
        raise ValueError("lab template must declare exactly the three planned NICs")
    for name, config in nics.items():
        if config["privateIPAllocationMethod"] != "Static":
            raise ValueError(f"{name} requires a static private address")
        verifier = name == "il-verifier-nic"
        if ("publicIPAddress" in config) != verifier:
            raise ValueError("the verifier is the only NIC eligible for a public IP")
    return nics


def check_network(template, boots):
    nics = fixture_nics(template)
    verifier = nics["il-verifier-nic"]["privateIPAddress"]
    groups = {r["name"]: r["properties"]["securityRules"] for r in template["resources"]
              if r["type"] == "Microsoft.Network/networkSecurityGroups"}
    vnets = [r for r in template["resources"] if r["type"] == "Microsoft.Network/virtualNetworks"]
    if len(vnets) != 1 or len(vnets[0]["properties"]["subnets"]) != 1:
        raise ValueError("lab template must define one isolated subnet")
    subnet = vnets[0]["properties"]["subnets"][0]["properties"]
    if subnet["defaultOutboundAccess"] is not False:
        raise ValueError("lab subnet must disable implicit public egress")
    network = ipaddress.IPv4Network(subnet["addressPrefix"])
    if ipaddress.IPv4Address(verifier) not in network:
        raise ValueError("verifier NIC is outside the lab subnet")
    addresses = set()
    sources = set()
    private_listeners = set()
    for case, boot in boots.items():
        address = ipaddress.IPv4Interface(boot["Address"])
        source, port = boot["Provisioner"].rsplit(":", 1)
        if (str(address.ip) != nics[f"il-{case}-nic"]["privateIPAddress"] or
                address.network != network or source != verifier or boot["Operator"] != verifier):
            raise ValueError(f"{case} measured boot network differs from Azure network")
        addresses.add(str(address.ip))
        sources.add(port)
        private_listeners.add(boot["OperationPort"])
    if len(addresses) != 2 or len(sources) != 2 or len(private_listeners) != 1:
        raise ValueError("lab requires distinct witness addresses and provisioning ports")
    witness = {rule["name"]: rule["properties"] for rule in groups["il-witness-nsg"]}
    peer = {rule["name"]: rule["properties"] for rule in groups["il-verifier-nsg"]}
    operation = witness["WitnessOperations"]
    provision = witness["WitnessProvision"]
    inbound = peer["WitnessProvision"]
    port, = private_listeners
    if (operation["sourceAddressPrefix"] != verifier or set(operation["destinationAddressPrefixes"]) != addresses or
            operation["destinationPortRange"] != port or operation["direction"] != "Inbound" or
            provision["destinationAddressPrefix"] != verifier or set(provision["sourceAddressPrefixes"]) != addresses or
            set(provision["destinationPortRanges"]) != sources or provision["direction"] != "Outbound" or
            inbound["destinationAddressPrefix"] != verifier or set(inbound["sourceAddressPrefixes"]) != addresses or
            set(inbound["destinationPortRanges"]) != sources or inbound["direction"] != "Inbound"):
        raise ValueError("Azure NSG listeners differ from measured endpoints")
    if peer["OperatorSSH"]["sourceAddressPrefix"] != "[parameters('operatorCidr')]":
        raise ValueError("verifier SSH must be limited to the operator parameter")
    if witness["DenyOtherOutbound"]["access"] != "Deny" or witness["DenyOtherInbound"]["access"] != "Deny":
        raise ValueError("witness NSG must deny traffic outside the specified rules")


def check_compute(template):
    verifier, witness = (resource["properties"] for resource in template["resources"])
    vnet = witness["networkProfile"]["networkInterfaces"]
    if (witness["hardwareProfile"]["vmSize"] != "Standard_DC2as_v5" or
            verifier["hardwareProfile"]["vmSize"] != "Standard_D2als_v7" or
            witness["securityProfile"] != {"securityType": "ConfidentialVM",
                                           "uefiSettings": {"secureBootEnabled": True, "vTpmEnabled": True}} or
            "osProfile" in witness or len(vnet) != 1):
        raise ValueError("witness template must use the approved SNP SKU and Secure Boot profile")
    layout = witness["storageProfile"]
    if (layout["osDisk"]["managedDisk"]["securityProfile"]["securityEncryptionType"] != "VMGuestStateOnly" or
            len(layout["dataDisks"]) != 1 or layout["dataDisks"][0]["lun"] != 0 or
            layout["dataDisks"][0]["createOption"] != "Attach" or
            layout["dataDisks"][0]["managedDisk"]["id"] !=
            "[resourceId('Microsoft.Compute/disks', format('il-{0}-ledger', parameters('target')))]"):
        raise ValueError("witness template must preserve the VM guest state and attach its enrolled ledger")


def parameters(output, name, **values):
    data = {"$schema": PARAMETER_SCHEMA, "contentVersion": "1.0.0.0",
            "parameters": {key: {"value": value} for key, value in values.items()}}
    with (output / f"{name}.parameters.json").open("x") as file:
        json.dump(data, file, indent=2)
        file.write("\n")


def prepare(args):
    source = args.fixtures.resolve(strict=True)
    operator = ipaddress.IPv4Network(args.operator_cidr)
    if operator.prefixlen != 32 or not operator.network_address.is_global or operator.network_address.is_multicast:
        raise ValueError("the public verifier ingress requires the operator's global IPv4 /32")
    if not re.fullmatch("[a-z0-9]{3,24}", args.staging_account):
        raise ValueError("staging account must be an Azure storage account name")
    ssh = args.ssh_public_key.read_text().strip()
    if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+(?: [^\r\n]*)?", ssh):
        raise ValueError("expected one OpenSSH Ed25519 public key")
    subprocess.run(["ssh-keygen", "-lf", str(args.ssh_public_key)], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    for cert in ("boot-ca", "provisioner"):
        pem = source / f"{cert}.pem"
        subprocess.run(["openssl", "x509", "-checkend", "14400", "-noout",
                        "-in", str(pem)], check=True, stdout=subprocess.DEVNULL, timeout=10)
        pem_der = subprocess.check_output(["openssl", "x509", "-outform", "DER", "-in", str(pem)], timeout=10)
        if pem_der != (source / f"{cert}.der").read_bytes():
            raise ValueError(f"{cert} PEM and DER differ")
    boot_ca = base64.b64encode((source / "boot-ca.der").read_bytes()).decode()
    templates = {name: read_json(ROOT / f"{name}.json")
                 for name in ("azure-lab-base", "azure-lab-compute", "azure-gallery")}
    boots = {case: read_json(source / f"{case}-boot.json") for case in TARGETS}
    check_network(templates["azure-lab-base"], boots)
    check_compute(templates["azure-lab-compute"])
    uploads = {}
    ledger_ids = set()
    profiles = set()
    for case, ledger in TARGETS.items():
        boot = boots[case]
        manifest_dir = source / f"disk-{case}"
        data_dir = source / f"ledger-{ledger}"
        reference = read_json(manifest_dir / "reference.json")
        data = read_json(data_dir / "ledger-reference.json")
        if embedded_boot(source / f"image-{case}", reference) != boot:
            raise ValueError(f"{case} loose Azure boot policy differs from the measured initramfs")
        if data["PartitionUUID"] != boot["Ledger"]:
            raise ValueError(f"{case} ledger does not match the measured partition UUID")
        if reference["SigningCertificateSHA256"] != sha(source / "boot-ca.pem"):
            raise ValueError(f"{case} image signing reference does not match the gallery certificate")
        if (boot["Certificate"] != base64.b64encode((source / "provisioner.der").read_bytes()).decode() or
                boot["Reviewer"] != (source / "reviewer.pub").read_bytes().hex()):
            raise ValueError(f"{case} boot policy does not match the prepared verifier and reviewer")
        ledger_ids.add(data["PartitionUUID"])
        profiles.add(reference["PCR11SHA256"])
        uploads[f"{case}-boot.vhd"] = artifact(manifest_dir / "witness.vhd", reference["VHDSHA256"])
        uploads[f"{case}-ledger.vhd"] = artifact(data_dir / "ledger.vhd", data["VHDSHA256"])
    if len(ledger_ids) != 2 or len(profiles) != 2:
        raise ValueError("the two fixtures must have different ledgers and boot measurements")
    output = args.output.resolve()
    output.mkdir(mode=0o700)
    parameters(output, "base", operatorCidr=str(operator), stagingAccount=args.staging_account)
    parameters(output, "gallery", stagingAccount=args.staging_account, bootCertificateDerBase64=boot_ca)
    parameters(output, "verifier", target="verifier", verifierSshPublicKey=ssh)
    for case in TARGETS:
        parameters(output, case, target=case)
    with (output / "uploads.json").open("x") as file:
        json.dump(uploads, file, indent=2)
        file.write("\n")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--fixtures", type=Path, required=True)
    p.add_argument("--operator-cidr", required=True)
    p.add_argument("--staging-account", required=True)
    p.add_argument("--ssh-public-key", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    try:
        prepare(p.parse_args())
    except (KeyError, TypeError, OSError, ValueError, subprocess.SubprocessError) as err:
        print(f"Azure hosted preparation refused: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
