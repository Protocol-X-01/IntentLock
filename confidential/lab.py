# Copyright 2026 Protocol-X. Synthetic measurements for simulator-only tests.
import struct,hashlib,json
def sha(b):return hashlib.sha256(b).digest()
def field(b):return struct.pack('<I',len(b))+b
def measure(d,exe):
 digest=sha((exe/'intentlock-confidential').read_bytes())
 event=bytes.fromhex('61dfe48bca93d211aa0d00e098032b8c')+struct.pack('<QQ',10,1)+'SecureBoot'.encode('utf-16-le')+b'\x01'
 ima=field(b'sha256:\0'+digest)+field(b'/signer\0')
 events={i:[sha(('fixture-'+str(i)).encode()).hex()] for i in [0,2,4,11]}
 events[7]=[sha(event).hex(),sha(b'approved-db').hex()]
 events[10]=[sha(b'fixture-runtime-policy').hex(),sha(ima).hex()]
 (d/'events').write_text(json.dumps(events))
def platform(d,key,exe):
 ak,name,fw=(d/'inventory').read_text().split()
 refs=json.loads((d/'events').read_text())
 def first(i):return sha(bytes(32)+bytes.fromhex(refs[str(i)][0])).hex()
 return dict(Witness=key,AK=ak,Qualified=name,Firmware=int(fw),PCR0=first(0),PCR2=first(2),PCR4=first(4),PCR11=first(11),SecureTail=refs['7'][1:],IMAPrefix=first(10),Executable=sha((exe/'intentlock-confidential').read_bytes()).hex(),IMATail=[])
