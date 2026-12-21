"""Sign a reviewed launch record on the independent verifier's machine."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

def compact(value):
    return json.dumps(value,separators=(",",":"),ensure_ascii=True).encode()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("measurement","target","seed","output"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--inventory", action="store_true")
    p.add_argument("--minutes",type=int,default=15)
    a=p.parse_args()
    measurement=json.loads(a.measurement.read_bytes())
    target=json.loads(a.target.read_bytes())
    order=("Witness","Product","Chip","Instance","Launch","IDKey","VCEK","MinSVN","MinTCB","MinBuild","MinVersion","AuthorKey")
    if set(target)!=set(order) or target["Launch"]!=measurement["Launch"] or not 1<=a.minutes<=60:
        p.error("target must match the independent launch result")
    for field,size in (("Witness",66),("Chip",128),("Instance",64),("Launch",96),("IDKey",96),("VCEK",64),("AuthorKey",96)):
        if field == "Instance" and a.inventory:
            if target[field] != "":
                p.error("inventory target requires an empty Instance")
            continue
        if not isinstance(target[field],str) or not re.fullmatch(f"[a-f0-9]{{{size}}}",target[field]) or not int(target[field],16):
            p.error("invalid "+field)
    if target["AuthorKey"] == target["IDKey"]:
        p.error("author and ID pins must differ")
    if target["Product"] not in ("Milan","Genoa","Turin"):
        p.error("unsupported product")
    for field,maximum in (("MinSVN",2**32-1),("MinTCB",2**64-1),("MinBuild",255),("MinVersion",65535)):
        if type(target[field]) is not int or not 0<target[field]<=maximum:
            p.error("invalid "+field)
    manifest=measurement["Manifest"]
    if not re.fullmatch("[a-f0-9]{64}",manifest):
        p.error("invalid manifest digest")
    with os.fdopen(os.open(a.seed,os.O_RDONLY|os.O_NOFOLLOW),"rb") as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077 or info.st_nlink!=1:
            p.error("reviewer seed must be owner-only")
        key=Ed25519PrivateKey.from_private_bytes(stream.read(33))
    plan={"Manifest":manifest,"Target":{k:target[k] for k in order},"Expires":int(time.time())+60*a.minutes}
    import base64
    domain=b"appliance-inventory" if a.inventory else b"appliance-approval"
    sig=key.sign(b"IntentLock/G18/"+domain+b"/v1\n"+compact(plan))
    with os.fdopen(os.open(a.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as stream:
        stream.write(compact({"Plan":plan,"Signature":base64.b64encode(sig).decode()}))

if __name__=="__main__":
    main()
