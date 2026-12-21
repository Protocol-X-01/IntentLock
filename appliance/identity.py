"""Prepare and verify the AMD SNP launch ID block on the independent signer."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

# ABI 1.0, mandatory reserved bit and single socket.
SNP_POLICY = 0x120100

def load_key(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_nlink != 1:
            raise ValueError("signing key must be an owner-only regular file")
        data = handle.read(16385)
        if len(data)>16384:
            raise ValueError("signing key exceeds size limit")
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP384R1):
        raise ValueError("expected a P-384 private key")
    return key

def prepare_identity(launch, guest_svn, family, image, id_key, author_key):
    from sevsnpmeasure import id_block as vendor
    if not 1 <= guest_svn <= 0xFFFFFFFF or len(family) != 16 or len(image) != 16 or len(launch) != 48:
        raise ValueError("invalid launch identity references")
    id_public = vendor.marshal_ec_public_key(id_key)
    author_public = vendor.marshal_ec_public_key(author_key)
    if id_public == author_public:
        raise ValueError("ID and author keys must be distinct")
    block = struct.pack("<48s16s16sIIQ", launch, family, image, 1, guest_svn, SNP_POLICY)
    auth = bytes(vendor.IdAuth(
        id_key_algo=1, auth_key_algo=1,
        block_sig=vendor.ECSignature.from_buffer_copy(vendor.sign_in_snp_format(id_key, block)),
        id_key=vendor.ECPubKey.from_buffer_copy(id_public),
        id_key_sig=vendor.ECSignature.from_buffer_copy(vendor.sign_in_snp_format(author_key, id_public)),
        author_key=vendor.ECPubKey.from_buffer_copy(author_public),
    ))
    return block, auth, hashlib.sha384(id_public).hexdigest(), hashlib.sha384(author_public).hexdigest()

def check_identity(block, auth, launch, id_pin, author_pin):
    if len(block) != 96 or len(auth) != 4096:
        raise ValueError("invalid launch identity structure size")
    version, svn, policy = struct.unpack_from("<IIQ", block, 80)
    if block[:48].hex() != launch or version != 1 or svn < 1 or policy != SNP_POLICY:
        raise ValueError("ID block does not match measured launch, SVN or required SNP policy")
    if struct.unpack_from("<II", auth) != (1, 1) or any(auth[8:64] + auth[1604:1664] + auth[3204:]):
        raise ValueError("invalid ID authentication structure")
    id_public, author_public = auth[576:1604], auth[2176:3204]
    if (id_pin == author_pin or hashlib.sha384(id_public).hexdigest() != id_pin or
            hashlib.sha384(author_public).hexdigest() != author_pin):
        raise ValueError("launch identity key digest mismatch")
    def public_key(encoded):
        if struct.unpack_from("<I",encoded)[0]!=2 or any(encoded[148:]):
            raise ValueError("invalid SNP P-384 public key")
        x=int.from_bytes(encoded[4:76],"little")
        y=int.from_bytes(encoded[76:148],"little")
        return ec.EllipticCurvePublicNumbers(x,y,ec.SECP384R1()).public_key()
    def signature(encoded):
        if any(encoded[144:]):
            raise ValueError("invalid SNP signature padding")
        return utils.encode_dss_signature(int.from_bytes(encoded[:72],"little"),
                                          int.from_bytes(encoded[72:144],"little"))
    public_key(id_public).verify(signature(auth[64:576]),block,ec.ECDSA(hashes.SHA384()))
    public_key(author_public).verify(signature(auth[1664:2176]),id_public,ec.ECDSA(hashes.SHA384()))
    return svn

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("reference","id-key","author-key","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--guest-svn",type=int,required=True)
    parser.add_argument("--family-id",required=True)
    parser.add_argument("--image-id",required=True)
    args=parser.parse_args()
    from cryptography.exceptions import InvalidSignature
    try:
        reference=json.loads(args.reference.read_bytes())
        if reference.get("FirmwareMode")!="single-rom" or not re.fullmatch("[a-f0-9]{96}",reference["Launch"]):
            raise ValueError("single-ROM launch reference required")
        block,auth,id_pin,author_pin=prepare_identity(bytes.fromhex(reference["Launch"]),args.guest_svn,
            bytes.fromhex(args.family_id),bytes.fromhex(args.image_id),load_key(args.id_key),load_key(args.author_key))
        check_identity(block,auth,reference["Launch"],id_pin,author_pin)
        args.output.mkdir(mode=0o700)
        (args.output/"id-block.bin").write_bytes(block)
        (args.output/"id-auth.bin").write_bytes(auth)
        (args.output/"identity.json").write_text(json.dumps(dict(
            Manifest=reference["Manifest"],Launch=reference["Launch"],IDKey=id_pin,
            AuthorKey=author_pin,GuestSVN=args.guest_svn),indent=2)+"\n")
    except (OSError,ValueError,KeyError,InvalidSignature) as error:
        parser.exit(1,f"launch identity refused: {error}\n")

if __name__=="__main__":
    main()
