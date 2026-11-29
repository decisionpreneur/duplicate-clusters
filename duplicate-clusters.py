#!/usr/bin/env python3
"""Report shared file contents between disjoint directory subtrees.

Run: python duplicate-clusters.py ROOT
Uses jdupes on PATH for ordinary trees. On Windows, trees containing file
reparse points are compared directly so cloud placeholders are included.
Reading online-only files can download their content.
For each pair of disjoint subtrees and each byte-identical content group,
the number of matching file pairs is the smaller of the two occurrence counts.
The shared byte count is their size multiplied by that number, summed over all
groups. Hard links count as paths; shared bytes are not necessarily disk savings.
"""

import hashlib
import os
import stat
import subprocess
import sys
from collections import Counter, defaultdict
from itertools import combinations


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: duplicate-clusters.py ROOT")
    root = os.path.abspath(sys.argv[1])
    if not os.path.isdir(root):
        raise SystemExit(f"Not a directory: {root!r}")

    # Directory IDs share parent links rather than repeating ancestor lists.
    directories = [root]
    parents = [0]
    memberships = [[]]
    duplicate_counts = [0]
    directory_ids = {root: 0}
    groups = []
    pairs = {}
    zero_paths = None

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
            memberships.append([])
            duplicate_counts.append(0)
            parent_id = directory_ids[item]
        return parent_id

    def add_group(group):
        nonlocal zero_paths
        if len(group) < 2:
            return
        paths = sorted(os.path.normpath(os.fsdecode(item)) for item in group)
        size = os.stat(paths[0]).st_size
        if size == 0:
            zero_paths = paths
            return
        direct = Counter(directory_id(os.path.dirname(path)) for path in paths)
        postings = Counter()
        for ident, count in direct.items():
            while ident:
                postings[ident] += count
                ident = parents[ident]
        ids = sorted(postings)
        retained = False
        for left, right in combinations(ids, 2):
            left_path = directories[left]
            right_path = directories[right]
            if (left_path.startswith(right_path + os.sep) or
                    right_path.startswith(left_path + os.sep)):
                continue
            matches = min(postings[left], postings[right])
            if not retained:
                group_id = len(groups)
                groups.append((size, paths))
                for ident in ids:
                    memberships[ident].append(group_id)
                    duplicate_counts[ident] += postings[ident]
                retained = True
            total = pairs.setdefault((left, right), [0, 0])
            total[0] += size * matches
            total[1] += matches

    buckets = defaultdict(list)
    placeholders = False
    if os.name == "nt":
        def onerror(error):
            raise error

        for directory, _, files in os.walk(root, onerror=onerror, followlinks=False):
            for name in files:
                path = os.path.join(directory, name)
                info = os.stat(path, follow_symlinks=False)
                if stat.S_ISREG(info.st_mode):
                    buckets[info.st_size].append(path)
                    placeholders |= bool(info.st_file_attributes & 0x441400)

    if placeholders:
        print("File reparse points found; reading online-only content may download it.",
              file=sys.stderr)

        def equal(left, right):
            with open(left, "rb") as a, open(right, "rb") as b:
                while True:
                    chunk = a.read(1024 * 1024)
                    if chunk != b.read(len(chunk)):
                        return False
                    if not chunk:
                        return not b.read(1)

        def digest(path, size, partial):
            h = hashlib.blake2b()
            with open(path, "rb") as stream:
                if partial:
                    h.update(stream.read(65536))
                    if size > 65536:
                        stream.seek(max(65536, size - 65536))
                        h.update(stream.read(65536))
                else:
                    while chunk := stream.read(1024 * 1024):
                        h.update(chunk)
            return h.digest()

        while buckets:
            size, paths = buckets.popitem()
            if len(paths) < 2:
                continue
            if size == 0:
                add_group(paths)
                continue
            samples = defaultdict(list)
            for path in paths:
                samples[digest(path, size, True)].append(path)
            for candidates in samples.values():
                if len(candidates) < 2:
                    continue
                hashes = defaultdict(list)
                if len(candidates) == 2:
                    hashes[b""].extend(candidates)
                else:
                    for path in candidates:
                        hashes[digest(path, size, False)].append(path)
                for same_hash in hashes.values():
                    if len(same_hash) < 2:
                        continue
                    exact = []
                    for path in same_hash:
                        for members in exact:
                            if equal(members[0], path):
                                members.append(path)
                                break
                        else:
                            exact.append([path])
                    for members in exact:
                        add_group(members)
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
                raise RuntimeError(f"jdupes exited with status {status}")
        except (OSError, ValueError, RuntimeError):
            process.terminate()
            process.wait()
            raise
        finally:
            process.stdout.close()

    zero_postings = Counter()
    if zero_paths:
        direct = Counter(directory_id(os.path.dirname(path)) for path in zero_paths)
        for ident, count in direct.items():
            while ident:
                zero_postings[ident] += count
                ident = parents[ident]
        group_id = len(groups)
        groups.append((0, zero_paths))
        for ident, count in zero_postings.items():
            memberships[ident].append(group_id)
            duplicate_counts[ident] += count
        for (left, right), total in pairs.items():
            total[1] += min(zero_postings[left], zero_postings[right])

    redundant = set()
    for (left, right), total in pairs.items():
        for child, other in ((left, right), (right, left)):
            parent = parents[child]
            if parent and duplicate_counts[parent] == duplicate_counts[child]:
                broader = tuple(sorted((parent, other)))
                if pairs.get(broader) == total:
                    redundant.add(broader)

    def print_pair(left, right, size, count):
        print(f"{size} shared bytes; {count} matching file pairs")
        print(repr(directories[left]))
        print(repr(directories[right]))
        left_groups = memberships[left]
        right_groups = memberships[right]
        i = j = 0
        while i < len(left_groups) and j < len(right_groups):
            if left_groups[i] < right_groups[j]:
                i += 1
            elif right_groups[j] < left_groups[i]:
                j += 1
            else:
                file_size, paths = groups[left_groups[i]]
                print(f"  {file_size} bytes each")
                for path in paths:
                    if path.startswith(directories[left] + os.sep):
                        print(f"    {path!r}")
                for path in paths:
                    if path.startswith(directories[right] + os.sep):
                        print(f"    {path!r}")
                i += 1
                j += 1
        print()

    for (left, right), (size, count) in sorted(
        pairs.items(), key=lambda item: (-item[1][0], -item[1][1],
                                         directories[item[0][0]], directories[item[0][1]])
    ):
        if count >= 2 and (left, right) not in redundant:
            print_pair(left, right, size, count)

    equivalent = {
        parents[ident] for ident in range(1, len(directories))
        if parents[ident] and duplicate_counts[parents[ident]] == duplicate_counts[ident]
    }
    zero_ids = sorted(ident for ident, count in zero_postings.items()
                      if count >= 2 and ident not in equivalent)
    for left, right in combinations(zero_ids, 2):
        if (left, right) in pairs:
            continue
        left_path, right_path = directories[left], directories[right]
        if (left_path.startswith(right_path + os.sep) or
                right_path.startswith(left_path + os.sep)):
            continue
        count = min(zero_postings[left], zero_postings[right])
        print_pair(left, right, 0, count)


if __name__ == "__main__":
    main()
