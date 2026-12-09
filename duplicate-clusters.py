#!/usr/bin/env python3
"""Report shared file contents between disjoint directory subtrees.

Run: python duplicate-clusters.py ROOT
On Unix-like systems other than Cygwin, uses jdupes on PATH. On Windows and
Cygwin, directory-aware size filtering precedes content comparison.
Directory links and junctions are not traversed.
The Windows reader avoids requesting recall and reports unavailable content.
For each pair of disjoint subtrees and each byte-identical content group,
the number of matching file pairs is the smaller of the two occurrence counts.
The shared byte count is their size multiplied by that number, summed over all
groups. Hard links count as paths; shared bytes are not necessarily disk savings.
The report also totals matching logical bytes on each side, including repeated
occurrences within that side. For distinct matching file objects it reports
filesystem-reported allocated bytes on each side and, separately, allocated
bytes in objects whose every hard link is on that side. These allocations are
not a measurement of freed space.
Only clusters with a positive shared byte count are reported; empty files
still contribute to their matching file counts. A group is labelled when its
paths in both reported subtrees refer to one local file object.
Unreadable paths are reported, and the process exits unsuccessfully after
reporting the groups established from readable paths.
"""

import hashlib
import heapq
import os
import stat
import subprocess
import sys
from bisect import bisect_left
from collections import Counter, defaultdict
from contextlib import ExitStack
from itertools import chain, combinations


class FileAccessError(Exception):
    def __init__(self, path, error):
        super().__init__(str(error))
        self.path = path
        self.error = error


if os.name == "nt":
    import ctypes

    class _FileStandardInfo(ctypes.Structure):
        _fields_ = [("allocation", ctypes.c_longlong), ("end", ctypes.c_longlong),
                    ("links", ctypes.c_uint32), ("deleted", ctypes.c_ubyte),
                    ("directory", ctypes.c_ubyte)]

    class _FileIdInfo(ctypes.Structure):
        _fields_ = [("volume", ctypes.c_uint64), ("identifier", ctypes.c_ubyte * 16)]

    class _FileAttributeTagInfo(ctypes.Structure):
        _fields_ = [("attributes", ctypes.c_uint32), ("tag", ctypes.c_uint32)]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _open_attributes = _kernel32.CreateFileW
    _open_attributes.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
                                 ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
                                 ctypes.c_void_p]
    _open_attributes.restype = ctypes.c_void_p
    _query_file_info = _kernel32.GetFileInformationByHandleEx
    _query_file_info.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p,
                                ctypes.c_uint32]
    _query_file_info.restype = ctypes.c_int
    _close_attributes = _kernel32.CloseHandle
    _close_attributes.argtypes = [ctypes.c_void_p]
    _close_attributes.restype = ctypes.c_int

    def file_object_info(path):
        name = os.path.abspath(path).replace("/", "\\")
        if len(name) >= 248 and not name.startswith("\\\\?\\"):
            name = "\\\\?\\UNC\\" + name[2:] if name.startswith("\\\\") else "\\\\?\\" + name
        handle = _open_attributes(name, 0x80, 7, None, 3, 0x300000, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            standard = _FileStandardInfo()
            identity = _FileIdInfo()
            attributes = _FileAttributeTagInfo()
            for kind, info in ((1, standard), (18, identity), (9, attributes)):
                if not _query_file_info(handle, kind, ctypes.byref(info), ctypes.sizeof(info)):
                    raise ctypes.WinError(ctypes.get_last_error())
            identifier = bytes(identity.identifier)
            if (not any(identifier) or standard.links == 0 or standard.allocation < 0 or
                    standard.deleted or standard.directory or
                    attributes.tag in (0xA0000003, 0xA000000C)):
                raise OSError("File object identity or allocation unavailable")
            return ((identity.volume, identifier), standard.allocation,
                    standard.links, standard.end)
        finally:
            if not _close_attributes(handle):
                raise ctypes.WinError(ctypes.get_last_error())
else:
    def file_object_info(path):
        info = os.stat(path, follow_symlinks=False)
        blocks = getattr(info, "st_blocks", None)
        if (not stat.S_ISREG(info.st_mode) or not info.st_ino or info.st_nlink <= 0 or
                blocks is None or blocks < 0):
            raise OSError("File object identity or allocation unavailable")
        block_bytes = 1024 if sys.platform == "cygwin" else 512
        return (info.st_dev, info.st_ino), blocks * block_bytes, info.st_nlink, info.st_size


_cygwin_library = None
_cygwin_converter = None


def cygwin_windows_path(path):
    global _cygwin_library, _cygwin_converter
    import ctypes

    if _cygwin_converter is None:
        library = "cygwin1.dll" if os.uname().sysname.startswith("CYGWIN") else "msys-2.0.dll"
        _cygwin_library = ctypes.CDLL(library, use_errno=True)
        _cygwin_converter = _cygwin_library.cygwin_conv_path
        _cygwin_converter.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p,
                                      ctypes.c_size_t]
        _cygwin_converter.restype = ctypes.c_ssize_t
    source = ctypes.create_string_buffer(os.fsencode(path))
    required = _cygwin_converter(1, source, None, 0)
    if required <= 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), path)
    result = ctypes.create_string_buffer(required)
    if _cygwin_converter(1, source, result, required):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), path)
    return ctypes.wstring_at(ctypes.addressof(result))


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: duplicate-clusters.py ROOT")
    root = os.path.abspath(sys.argv[1])
    if not os.path.isdir(root):
        raise SystemExit(f"Not a directory: {root!r}")

    # Directory IDs share parent links rather than repeating ancestor lists.
    directories = [root]
    parents = [0]
    children = [[]]
    memberships = [[]]
    duplicate_counts = [0]
    directory_ids = {root: 0}
    groups = []
    failures = {}
    jdupes_status = 0

    def record_failure(path, error):
        if path not in failures:
            failures[path] = str(error)
            print(f"Cannot read {path!r}: {error}", file=sys.stderr)

    def directory_id(path):
        path = os.path.normpath(path)
        chain = []
        while path not in directory_ids:
            if os.path.normcase(path) == os.path.normcase(root):
                path = root
                break
            parent = os.path.dirname(path)
            if parent == path:
                raise ValueError(f"Path outside root: {path!r}")
            chain.append(path)
            path = parent
        parent_id = directory_ids[path]
        for item in reversed(chain):
            directory_ids[item] = len(directories)
            directories.append(item)
            parents.append(parent_id)
            children.append([])
            children[parent_id].append(directory_ids[item])
            memberships.append([])
            duplicate_counts.append(0)
            parent_id = directory_ids[item]
        return parent_id

    def spans_directories(paths):
        deepest = None
        for path in paths:
            parent = os.path.normpath(os.path.dirname(path))
            if deepest is None:
                deepest = parent
            elif parent != deepest:
                prefix = parent if parent.endswith(os.sep) else parent + os.sep
                if not deepest.startswith(prefix):
                    prefix = deepest if deepest.endswith(os.sep) else deepest + os.sep
                    if not parent.startswith(prefix):
                        return True
                    deepest = parent
        return False

    def add_group(group):
        if len(group) < 2:
            return
        paths = sorted(os.path.normpath(os.fsdecode(item)) for item in group)
        if not spans_directories(paths):
            return
        while paths:
            try:
                size = os.stat(paths[0]).st_size
                break
            except OSError as exc:
                record_failure(paths.pop(0), exc)
        if len(paths) < 2 or not spans_directories(paths):
            return
        direct_paths = Counter(os.path.dirname(path) for path in paths)
        direct = Counter({directory_id(path): count for path, count in direct_paths.items()})
        postings = Counter()
        for ident, count in direct.items():
            while ident:
                postings[ident] += count
                ident = parents[ident]
        if not postings:
            return
        group_id = len(groups)
        groups.append((size, paths, postings))
        for ident, count in postings.items():
            memberships[ident].append((group_id, count))
            duplicate_counts[ident] += count

    buckets = {}
    placeholders = False
    native_no_recall = os.name == "nt" or sys.platform == "cygwin"
    if native_no_recall:
        pending_directories = [root]
        while pending_directories:
            directory = pending_directories.pop()
            try:
                with os.scandir(directory) as entries:
                    for entry in entries:
                        try:
                            info = entry.stat(follow_symlinks=False)
                        except OSError as exc:
                            record_failure(entry.path, exc)
                            continue
                        if stat.S_ISDIR(info.st_mode):
                            if getattr(info, "st_reparse_tag", 0) not in (0xA0000003, 0xA000000C):
                                pending_directories.append(entry.path)
                        elif (stat.S_ISREG(info.st_mode) and
                              getattr(info, "st_reparse_tag", 0) != 0xA000001D):
                            previous = buckets.get(info.st_size)
                            if previous is None:
                                buckets[info.st_size] = entry.path
                            elif isinstance(previous, str):
                                buckets[info.st_size] = [previous, entry.path]
                            else:
                                previous.append(entry.path)
                            placeholders |= bool(getattr(info, "st_file_attributes", 0) & 0x441400)
            except OSError as exc:
                record_failure(directory, exc)

    if native_no_recall:
        if placeholders:
            print("Windows reparse files found; online-only content is not requested.", file=sys.stderr)

        import ctypes
        if os.name == "nt":
            import msvcrt
            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        else:
            kernel = ctypes.CDLL("kernel32.dll", use_errno=True)
            get_attributes = kernel.GetFileAttributesW
            get_attributes.argtypes = [ctypes.c_wchar_p]
            get_attributes.restype = ctypes.c_uint32
            get_last_error = kernel.GetLastError
            get_last_error.restype = ctypes.c_uint32
            cygwin_windows_path(root)
            attach_handle = _cygwin_library.cygwin_attach_handle_to_fd
            attach_handle.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p,
                                      ctypes.c_int, ctypes.c_uint32]
            attach_handle.restype = ctypes.c_int
        create_file = kernel.CreateFileW
        create_file.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
                                ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
                                ctypes.c_void_p]
        create_file.restype = ctypes.c_void_p
        close_handle = kernel.CloseHandle
        close_handle.argtypes = [ctypes.c_void_p]
        close_handle.restype = ctypes.c_int

        def windows_error():
            if os.name == "nt":
                return ctypes.WinError(ctypes.get_last_error())
            error = get_last_error()
            return OSError(error, "Windows file operation failed")

        def opened(path):
            try:
                if os.name == "nt":
                    info = os.stat(path, follow_symlinks=False)
                    attributes = info.st_file_attributes
                    name = os.path.abspath(path).replace("/", "\\")
                else:
                    name = cygwin_windows_path(path)
                if len(name) >= 248 and not name.startswith("\\\\?\\"):
                    name = "\\\\?\\UNC\\" + name[2:] if name.startswith("\\\\") else "\\\\?\\" + name
                if os.name != "nt":
                    attributes = get_attributes(name)
                    if attributes == 0xFFFFFFFF:
                        raise windows_error()
                if attributes & 0x440000 or (attributes & 0x1000 and attributes & 0x400):
                    raise OSError("Online-only content requires recall")
                handle = create_file(name, 0x80000000, 7, None, 3, 0x00100000, None)
                if handle == ctypes.c_void_p(-1).value:
                    raise windows_error()
                try:
                    if os.name == "nt":
                        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
                    else:
                        fd = attach_handle(os.fsencode(path), -1, handle,
                                           getattr(os, "O_BINARY", 0), 0x80000000)
                        if fd < 0:
                            error = ctypes.get_errno()
                            raise OSError(error, os.strerror(error), path)
                except BaseException as exc:
                    if not close_handle(handle):
                        raise windows_error() from exc
                    raise
                try:
                    return os.fdopen(fd, "rb")
                except BaseException:
                    os.close(fd)
                    raise
            except OSError as exc:
                raise FileAccessError(path, exc) from exc

        def read(stream, path, length):
            try:
                return stream.read(length)
            except OSError as exc:
                raise FileAccessError(path, exc) from exc

        def equal(left, right):
            with opened(left) as a, opened(right) as b:
                while True:
                    chunk = read(a, left, 1024 * 1024)
                    if chunk != read(b, right, len(chunk)):
                        return False
                    if not chunk:
                        return not read(b, right, 1)

        def digest(path, size, partial):
            h = hashlib.blake2b()
            try:
                with opened(path) as stream:
                    if partial:
                        h.update(stream.read(65536))
                        if size > 65536:
                            stream.seek(max(65536, size - 65536))
                            h.update(stream.read(65536))
                    else:
                        while chunk := stream.read(1024 * 1024):
                            h.update(chunk)
            except OSError as exc:
                raise FileAccessError(path, exc) from exc
            return h.digest()

        def add_exact_groups(paths, aliases):
            pending = list(paths)
            known = []
            while pending or known:
                if known:
                    reference, matched, remaining = known[0], known, pending
                    known = []
                else:
                    reference, remaining = pending[0], pending[1:]
                    matched = [reference]
                mismatched = []
                reference_failed = False
                for offset in range(0, len(remaining), 16):
                    batch = remaining[offset:offset + 16]
                    live = list(batch)
                    try:
                        with ExitStack() as stack:
                            source = stack.enter_context(opened(reference))
                            active = []
                            for path in batch:
                                try:
                                    stream = stack.enter_context(opened(path))
                                except FileAccessError as exc:
                                    record_failure(exc.path, exc.error)
                                    add_group(aliases[path])
                                    live.remove(path)
                                else:
                                    active.append((path, stream))
                            while active:
                                chunk = read(source, reference, 1024 * 1024)
                                survivors = []
                                for path, stream in active:
                                    try:
                                        other = read(stream, path, len(chunk) if chunk else 1)
                                    except FileAccessError as exc:
                                        record_failure(exc.path, exc.error)
                                        add_group(aliases[path])
                                        live.remove(path)
                                        stream.close()
                                        continue
                                    if chunk and other == chunk:
                                        survivors.append((path, stream))
                                    else:
                                        live.remove(path)
                                        stream.close()
                                        if not chunk and not other:
                                            matched.append(path)
                                        else:
                                            mismatched.append(path)
                                active = survivors
                    except FileAccessError as exc:
                        record_failure(exc.path, exc.error)
                        add_group(aliases[reference])
                        known = matched[1:]
                        pending = mismatched + live + remaining[offset + len(batch):]
                        reference_failed = True
                        break
                if not reference_failed:
                    add_group([path for member in matched for path in aliases[member]])
                    pending = mismatched

        while buckets:
            size, paths = buckets.popitem()
            if isinstance(paths, str):
                continue
            if not spans_directories(paths):
                continue
            if size == 0:
                add_group(paths)
                continue
            # Several names for one file are already byte-identical. Compare
            # each distinct file object once, then restore every path when
            # constructing the content group.
            representatives = []
            aliases = {}
            linked = {}
            for path in paths:
                try:
                    info = os.stat(path, follow_symlinks=False)
                except OSError as exc:
                    record_failure(path, exc)
                    continue
                identity = (info.st_dev, info.st_ino) if info.st_ino and info.st_nlink > 1 else None
                if identity is not None and identity in linked:
                    aliases[linked[identity]].append(path)
                else:
                    representatives.append(path)
                    aliases[path] = [path]
                    if identity is not None:
                        linked[identity] = path
            if len(representatives) < 2:
                if representatives:
                    add_group(aliases[representatives[0]])
                continue
            if size <= 131072 and len(representatives) == 2:
                try:
                    identical = equal(representatives[0], representatives[1])
                except FileAccessError as exc:
                    record_failure(exc.path, exc.error)
                    identical = False
                if identical:
                    add_group(aliases[representatives[0]] + aliases[representatives[1]])
                else:
                    for path in representatives:
                        add_group(aliases[path])
                continue
            samples = defaultdict(list)
            for path in representatives:
                try:
                    samples[digest(path, size, True)].append(path)
                except FileAccessError as exc:
                    record_failure(exc.path, exc.error)
                    add_group(aliases[path])
            for candidates in samples.values():
                if len(candidates) < 2:
                    add_group(aliases[candidates[0]])
                    continue
                hashes = defaultdict(list)
                if len(candidates) == 2 or size <= 131072:
                    hashes[b""].extend(candidates)
                else:
                    for path in candidates:
                        try:
                            hashes[digest(path, size, False)].append(path)
                        except FileAccessError as exc:
                            record_failure(exc.path, exc.error)
                            add_group(aliases[path])
                for same_hash in hashes.values():
                    if len(same_hash) < 2:
                        add_group(aliases[same_hash[0]])
                        continue
                    add_exact_groups(same_hash, aliases)
    else:
        del buckets
        try:
            process = subprocess.Popen(
                ["jdupes", "-r", "-0", "-H", "-z", root],
                stdout=subprocess.PIPE,
            )
        except OSError as exc:
            raise SystemExit(f"Cannot start jdupes: {exc}") from exc

        group = []
        pending = b""
        saw_nul = False
        try:
            while chunk := process.stdout.read(1024 * 1024):
                fields = (pending + chunk).split(b"\0")
                pending = fields.pop()
                if fields:
                    saw_nul = True
                for field in fields:
                    if field:
                        group.append(field)
                    else:
                        add_group(group)
                        group.clear()
            if pending.strip() and (saw_nul or pending.strip() != b"No duplicates found."):
                raise ValueError("Unexpected or incomplete jdupes output")
            add_group(group)
            status = process.wait()
            if status:
                jdupes_status = status
                print(f"jdupes exited with status {status}; results are incomplete.", file=sys.stderr)
        except (OSError, ValueError, RuntimeError):
            process.terminate()
            process.wait()
            raise
        finally:
            process.stdout.close()

    # Every disjoint pair belongs to exactly one pair of sibling subtrees at
    # its lowest common ancestor. Seed only those sibling pairs.
    seeds = {}
    empty_postings = []
    for group_id in range(len(groups)):
        size, paths, postings = groups[group_id]
        if size:
            siblings = defaultdict(list)
            for ident, count in postings.items():
                if duplicate_counts[ident] >= 2:
                    siblings[parents[ident]].append((ident, count))
            for entries in siblings.values():
                for (left, left_count), (right, right_count) in combinations(sorted(entries), 2):
                    matches = min(left_count, right_count)
                    total = seeds.setdefault((left, right), [0, 0, 0, 0])
                    total[0] += size * matches
                    total[1] += matches
                    total[2] += left_count
                    total[3] += right_count
            postings.clear()
        else:
            empty_postings.append(postings)
        groups[group_id] = (size, paths)

    queue = []
    for (left, right), (size, count, left_total, right_total) in seeds.items():
        for postings in empty_postings:
            left_count = postings.get(left, 0)
            right_count = postings.get(right, 0)
            if left_count and right_count:
                count += min(left_count, right_count)
                left_total += left_count
                right_total += right_count
        if count >= 2:
            queue.append((-size, -count, left, right, 0, left_total, right_total))
    heapq.heapify(queue)
    del seeds, empty_postings

    equivalent = {
        parents[ident] for ident in range(1, len(directories))
        if parents[ident] and duplicate_counts[parents[ident]] == duplicate_counts[ident]
    }

    def subtree_paths(ident, paths):
        prefix = directories[ident] + os.sep
        index = bisect_left(paths, prefix)
        while index < len(paths) and paths[index].startswith(prefix):
            yield paths[index]
            index += 1

    def single_file_object(paths, count, size):
        first_path = next(paths)
        first = allocated_info(first_path, size)
        if first is None:
            return None
        identity, _, links, _ = first
        if links < count:
            return False
        for path in paths:
            info = allocated_info(path, size)
            if info is None:
                return None
            if info[0] != identity:
                return False
        return True

    allocation_cache = {}

    def allocated_info(path, expected_size):
        if path not in allocation_cache:
            try:
                allocation_cache[path] = file_object_info(path)
            except OSError as exc:
                record_failure(path, exc)
                allocation_cache[path] = None
        info = allocation_cache[path]
        if info is not None and info[3] != expected_size:
            record_failure(path, OSError("File size changed during the scan"))
            return None
        return info

    def overlap(left, right, report=False):
        left_groups = memberships[left]
        right_groups = memberships[right]
        i = j = 0
        size = count = left_total = right_total = one_object_bytes = 0
        left_bytes = right_bytes = 0
        objects = {} if report else None
        unavailable = [0, 0] if report else None
        while i < len(left_groups) and j < len(right_groups):
            left_id, left_count = left_groups[i]
            right_id, right_count = right_groups[j]
            if left_id < right_id:
                i += 1
            elif right_id < left_id:
                j += 1
            else:
                file_size, paths = groups[left_id]
                matches = min(left_count, right_count)
                size += file_size * matches
                count += matches
                left_total += left_count
                right_total += right_count
                if report:
                    left_bytes += file_size * left_count
                    right_bytes += file_size * right_count
                    selected = chain(subtree_paths(left, paths), subtree_paths(right, paths))
                    status = single_file_object(selected, left_count + right_count, file_size)
                    if status:
                        one_object_bytes += file_size * matches
                    suffix = " (one local file object)" if status else (
                        " (local file identity unavailable)" if status is None else "")
                    print(f"  {file_size} bytes each{suffix}")
                    for side, ident in enumerate((left, right)):
                        for path in subtree_paths(ident, paths):
                            print(f"    {path!r}")
                            info = allocated_info(path, file_size)
                            if info is None:
                                unavailable[side] += 1
                                continue
                            identity, allocated, links, _ = info
                            entry = objects.get(identity)
                            if entry is None:
                                entry = [allocated, links, 0, 0, True, path, left_id]
                                objects[identity] = entry
                            elif (entry[0], entry[1], entry[6]) != (allocated, links, left_id):
                                entry[4] = False
                                record_failure(path, OSError("File object metadata changed during the scan"))
                            entry[2 + side] += 1
                i += 1
                j += 1
        if report:
            print(f"  {left_bytes} matching logical bytes on left; {right_bytes} on right")
            if one_object_bytes:
                print(f"  {one_object_bytes} logical bytes already share one local object per content group")
                print(f"  {size - one_object_bytes} shared logical bytes remain outside those groups")
            allocated = [0, 0]
            all_links = [0, 0]
            for entry in objects.values():
                space, links, left_paths, right_paths, valid, path, _ = entry
                if left_paths + right_paths > links:
                    valid = False
                    record_failure(path, OSError("File hard-link count changed during the scan"))
                if not valid:
                    unavailable[0] += left_paths
                    unavailable[1] += right_paths
                    continue
                for side, count_on_side in enumerate((left_paths, right_paths)):
                    if count_on_side:
                        allocated[side] += space
                    if count_on_side == links:
                        all_links[side] += space
            print(f"  {allocated[0]} known allocated bytes on left; {allocated[1]} on right")
            print(f"  {all_links[0]} allocated bytes in objects with all links on left; {all_links[1]} on right")
            if any(unavailable):
                print(f"  Allocation or identity unavailable for {unavailable[0]} left paths; {unavailable[1]} right paths")
        return size, count, left_total, right_total

    def covered_by_child(parent, other, parent_total):
        parent_groups = memberships[parent]
        other_groups = memberships[other]
        i = j = 0
        while i < len(parent_groups) and j < len(other_groups):
            parent_id = parent_groups[i][0]
            other_id = other_groups[j][0]
            if parent_id < other_id:
                i += 1
            elif other_id < parent_id:
                j += 1
            else:
                prefix = directories[parent] + os.sep
                paths = groups[parent_id][1]
                index = bisect_left(paths, prefix)
                if index < len(paths) and paths[index].startswith(prefix):
                    remainder = paths[index][len(prefix):]
                    if os.sep not in remainder:
                        return False
                    child = directory_ids[os.path.join(directories[parent],
                                                       remainder.split(os.sep, 1)[0])]
                    return overlap(child, other)[2] == parent_total
                return False
        return False

    def push(left, right, phase):
        if duplicate_counts[left] < 2 or duplicate_counts[right] < 2:
            return
        size, count, left_total, right_total = overlap(left, right)
        if size and count >= 2:
            heapq.heappush(queue, (-size, -count, left, right, phase,
                                   left_total, right_total))

    # Descend the left subtree first, then the right. This gives each pair a
    # unique path from its seed; a child's overlap cannot exceed its parent's.
    while queue:
        negative_size, negative_count, left, right, phase, left_total, right_total = heapq.heappop(queue)
        if (left not in equivalent and right not in equivalent and
                not covered_by_child(left, right, left_total) and
                not covered_by_child(right, left, right_total)):
            print(f"{-negative_size} shared logical bytes; {-negative_count} matching file pairs", flush=True)
            print(repr(directories[left]))
            print(repr(directories[right]))
            overlap(left, right, report=True)
            print()
        if phase == 0:
            for ident in children[left]:
                push(ident, right, 0)
        for ident in children[right]:
            push(left, ident, 1)

    if failures or jdupes_status:
        raise SystemExit(f"Unreadable paths: {len(failures)}; jdupes status: {jdupes_status}; results are incomplete.")


if __name__ == "__main__":
    main()
