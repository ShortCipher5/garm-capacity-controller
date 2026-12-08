"""Offline admission of the exact sqv root archive as ordered runtime bytes.

This is not an extractor: archive bytes never drive path, type, mode, size or
link resolution. Only approved manifest fields drive fixed byte comparisons.
No trust/verification proof, file, descriptor or process is created here.
"""

from hashlib import sha256
import tarfile

from assemble_sqv_verifier import DIRS, FILES, LINKS, MAX_PAYLOAD, _manifest

CANDIDATE_ARCHIVE_SHA256 = "1e50307a8cb930d2a55c5802e467ff5f2ec2ed4ea22b6e487a2187925fafb2ca"
CANDIDATE_MANIFEST_SHA256 = "bb48763e4b2235e75df3056a86be3d0640529c6f20da36969486ecf408b7f3e4"
CANDIDATE_ARCHIVE_SIZE = 5_570_560
_MAX_ARCHIVE_SIZE = MAX_PAYLOAD + (len(DIRS) + 2 * len(FILES) + len(LINKS) + 2) * tarfile.BLOCKSIZE + tarfile.RECORDSIZE


def _header(path, entry):
    header = tarfile.TarInfo(path)
    header.uid = header.gid = 0
    header.uname = header.gname = "root"
    header.mtime = 0
    header.mode = entry["mode"]
    if entry["type"] == "dir":
        header.type = tarfile.DIRTYPE
    elif entry["type"] == "symlink":
        header.type = tarfile.SYMTYPE
        header.linkname = entry["target"]
    else:
        header.size = entry["size"]
    return header.tobuf(format=tarfile.USTAR_FORMAT, encoding="ascii", errors="strict")


def _read_pinned(archive, manifest, *, archive_size, archive_sha256, manifest_sha256):
    if (type(archive) is not bytes or not 0 < len(archive) <= _MAX_ARCHIVE_SIZE
            or len(archive) != archive_size):
        raise ValueError("unexpected verifier archive size or type")
    if sha256(archive).hexdigest() != archive_sha256:
        raise ValueError("verifier archive digest mismatch")
    entries = _manifest(manifest, manifest_sha256)
    archive_view = memoryview(archive)
    offset = 0
    files = []
    for path in (*sorted(DIRS), *sorted(FILES), *sorted(LINKS)):
        entry = entries[path]
        expected = _header(path, entry)
        if (len(expected) != tarfile.BLOCKSIZE
                or archive_view[offset : offset + tarfile.BLOCKSIZE] != expected):
            raise ValueError("verifier archive header differs from canonical inventory")
        offset += tarfile.BLOCKSIZE
        if entry["type"] != "file":
            continue
        size = entry["size"]
        padded = (size + tarfile.BLOCKSIZE - 1) // tarfile.BLOCKSIZE * tarfile.BLOCKSIZE
        end = offset + padded
        content = archive_view[offset : offset + size]
        if end > len(archive) or sha256(content).hexdigest() != entry["sha256"]:
            raise ValueError("verifier archive file differs from manifest")
        if any(archive_view[offset + size : end]):
            raise ValueError("nonzero verifier archive file padding")
        files.append((path, content))
        offset = end
    # tarfile emits precisely two zero blocks plus enough zeros to finish the
    # final USTAR transport record. Reject duplicate headers after EOF, short
    # terminators, appendable bytes, or even excessive all-zero trailing records.
    terminal = offset + 2 * tarfile.BLOCKSIZE
    full_size = (terminal + tarfile.RECORDSIZE - 1) // tarfile.RECORDSIZE * tarfile.RECORDSIZE
    if len(archive) != full_size or any(archive_view[offset:]):
        raise ValueError("noncanonical verifier archive terminator")
    return tuple((path, content.tobytes()) for path, content in files)


def read_candidate(archive, manifest):
    """Return the seven regular runtime files as ordered (fixed path, bytes) pairs.

    The manifest and archive must equal the exact measured candidate. Passing
    this comparison does not establish signer authority, approve the candidate,
    verify how a caller acquired it, or qualify a later execution.
    """
    return _read_pinned(
        archive, manifest,
        archive_size=CANDIDATE_ARCHIVE_SIZE,
        archive_sha256=CANDIDATE_ARCHIVE_SHA256,
        manifest_sha256=CANDIDATE_MANIFEST_SHA256,
    )
