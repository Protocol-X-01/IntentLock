# IntentLock snapshots · format 1

Use a trusted local store outside the workspace. Use a dedicated directory owned by your account with mode 0700. Keep backups and expected IDs separately. Snapshot contents include hidden files, configuration files, credentials and binary data if present. Nothing is encrypted or selectively ignored.

## Example

The example uses the tests directory. The full development checkout contains a review symlink, which intentionally prevents whole-tree capture.

```sh
cd /home/protocol-x/intentlock
store="$HOME/.local/share/intentlock/snapshots"
(umask 077 && mkdir -p "$store")
./bin/intentlock snapshot "$PWD/tests" "$store"
```

Keep the returned lowercase sha256 value in a trusted record. The following ID identifies the local test fixture captured on 20 December 2026. Replace it with your own saved ID for a different capture.

```sh
id=ff7221dd30d40565b071571fc0de7ae8645155880a00ec2f9dd8e879d4e67f68
./bin/intentlock verify "$store" "$id"
./bin/intentlock snap-list "$store" "$id"
./bin/intentlock snap-read "$store" "$id" trace.sh
```

Each view independently checks the whole archive against the supplied ID. A successful verify does not authorize a future read by pathname. Consume only the verified returned data. Every record remains untrusted. Never run or source a preview.

## Guarantees and boundaries

1. The launcher checks the root and private store. Paths must be separate. Use trusted local mounts without aliases, automounts or bind mounts between trees. Snapshot creation needs O_TMPFILE, directory fsync and linkat with AT_EMPTY_PATH. All snapshot operations require non-executable sealable memfd support. Missing protections stop the operation.
2. Capture recursively pins entries and checks type, mount, link count and metadata. Symlinks, multiply linked regular files, devices, FIFOs, sockets, nested mounts and unreadable or invalid entries fail the entire capture. Entries are never skipped to make a scan succeed.
3. Two scans must produce identical archives. The first is sealed in kernel memory before comparison. These scans detect common concurrent edits. They cannot establish a single atomic timestamp for a live tree. Use a quiescent or filesystem-frozen source if that property matters.
4. The SHA-256 ID covers a versioned, deterministic representation. Sorted UTF-8 relative paths, directory entries including empty ones, file bytes and one executable flag are included. Ownership, timestamps, ACLs, extended attributes and other mode bits are excluded. This is an inspection format, unsuitable for full filesystem restoration.
5. Creation preopens a private unnamed staging inode with mode 0400. Only that descriptor and the in-memory descriptor gain additional write permission. The launcher synchronizes the staged file, publishes a complete object without replacement, synchronizes the directory, then compares stored bytes. Repeated identical captures reuse a matching object. A conflict fails. A failure after linking can leave a complete object. Require a success response before recording the ID.
6. On every read the launcher pins the object, checks permissions, loads a bounded copy and checks that Linux has blocked writes, growth, shrinking, changes to executable bits and further changes to the seal set. It hashes that read-only mapping, validates the framing and serves only the same bytes. The process releases the mapping after constructing its response. No live workspace is needed.
7. The persistent object is read-only and tamper-evident. Its owner or an administrator can change permissions, replace it or delete it. The immutable copy exists in memory for the operation. A trusted external digest is essential. A digest selected by an attacker cannot establish provenance, freshness or approval.

## Limits

- 8 MiB per file, 32 MiB for the complete encoded object, 16,384 records, 4,096 entries per directory.
- Up to 64 path components, 255 bytes per name and 4,096 bytes per relative path.
- Text previews retain the 64 KiB UTF-8 limit and reject NUL. Binary data still contributes to integrity.
- Working memory may exceed the encoded size because capture holds an additional scan and temporary buffers. No time deadline is imposed on filesystem operations.

The wire format starts with ASCII IntentLock, NUL, v1, NUL and a big-endian uint32 count. Each record contains a one-byte tag (d, f or x), big-endian uint16 path length, big-endian uint32 data length, path bytes and data bytes. Directories carry no data. Readers reject invalid order, duplicates, unlisted parents and trailing bytes.
