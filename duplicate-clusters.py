#!/usr/bin/env python3
"""Report shared file contents between disjoint directory subtrees.

Run: python duplicate-clusters.py ROOT
Uses jdupes on PATH on Unix-like systems. On Windows, directory-aware size
filtering precedes content comparison.
Directory links and junctions are not traversed.
The Windows reader avoids requesting recall and reports unavailable content.
For each pair of disjoint subtrees and each byte-identical content group,
the number of matching file pairs is the smaller of the two occurrence counts.
The shared byte count is their size multiplied by that number, summed over all
groups. Hard links count as paths; shared bytes are not necessarily disk savings.
The report also totals matching logical bytes on each side, including repeated
occurrences within that side.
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
    if os.name == "nt":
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
                        elif stat.S_ISREG(info.st_mode):
                            previous = buckets.get(info.st_size)
                            if previous is None:
                                buckets[info.st_size] = entry.path
                            elif isinstance(previous, str):
                                buckets[info.st_size] = [previous, entry.path]
                            else:
                                previous.append(entry.path)
                            placeholders |= bool(info.st_file_attributes & 0x441400)
            except OSError as exc:
                record_failure(directory, exc)

    if os.name == "nt":
        if placeholders:
            print("Windows reparse files found; online-only content is not requested.", file=sys.stderr)

        import ctypes
        import msvcrt

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        create_file = kernel.CreateFileW
        create_file.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
                                ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
                                ctypes.c_void_p]
        create_file.restype = ctypes.c_void_p
        close_handle = kernel.CloseHandle
        close_handle.argtypes = [ctypes.c_void_p]
        close_handle.restype = ctypes.c_int

        def opened(path):
            try:
                info = os.stat(path, follow_symlinks=False)
                attributes = info.st_file_attributes
                if attributes & 0x440000 or (attributes & 0x1000 and attributes & 0x400):
                    raise OSError("Online-only content requires recall")
                name = os.path.abspath(path).replace("/", "\\")
                if len(name) >= 248 and not name.startswith("\\\\?\\"):
                    name = "\\\\?\\UNC\\" + name[2:] if name.startswith("\\\\") else "\\\\?\\" + name
                handle = create_file(name, 0x80000000, 7, None, 3, 0x00100000, None)
                if handle == ctypes.c_void_p(-1).value:
                    raise ctypes.WinError(ctypes.get_last_error())
                try:
                    fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
                except BaseException:
                    close_handle(handle)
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

    def single_file_object(paths, count):
        first_path = next(paths)
        try:
            first = os.stat(first_path, follow_symlinks=False)
            identity = (first.st_dev, first.st_ino)
            if not first.st_ino or first.st_nlink < count:
                return False
            for path in paths:
                info = os.stat(path, follow_symlinks=False)
                if (info.st_dev, info.st_ino) != identity:
                    return False
            return True
        except OSError as exc:
            record_failure(exc.filename or first_path, exc)
            return None

    def overlap(left, right, report=False):
        left_groups = memberships[left]
        right_groups = memberships[right]
        i = j = 0
        size = count = left_total = right_total = one_object_bytes = 0
        left_bytes = right_bytes = 0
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
                    status = single_file_object(selected, left_count + right_count)
                    if status:
                        one_object_bytes += file_size * matches
                    suffix = " (one local file object)" if status else (
                        " (local file identity unavailable)" if status is None else "")
                    print(f"  {file_size} bytes each{suffix}")
                    for ident in (left, right):
                        for path in subtree_paths(ident, paths):
                            print(f"    {path!r}")
                i += 1
                j += 1
        if report:
            print(f"  {left_bytes} matching logical bytes on left; {right_bytes} on right")
            if one_object_bytes:
                print(f"  {one_object_bytes} logical bytes already share one local object per content group")
                print(f"  {size - one_object_bytes} shared logical bytes remain outside those groups")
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
