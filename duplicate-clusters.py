#!/usr/bin/env python3
"""Report shared file contents between disjoint directory subtrees.

Run: python duplicate-clusters.py ROOT
Requires jdupes on PATH. Reading online-only files can download their content.
For each pair of disjoint subtrees and each byte-identical content group,
the number of matching file pairs is the smaller of the two occurrence counts.
The shared byte count is their size multiplied by that number, summed over all
groups. Hard links count as paths; shared bytes are not necessarily disk savings.
"""

import os
import subprocess
import sys
from collections import Counter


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
        if len(group) < 2:
            return
        paths = sorted(os.path.normpath(os.fsdecode(item)) for item in group)
        size = os.stat(paths[0]).st_size
        direct = Counter(directory_id(os.path.dirname(path)) for path in paths)
        postings = Counter()
        for ident, count in direct.items():
            while ident:
                postings[ident] += count
                ident = parents[ident]
        ids = sorted(postings)
        retained = False
        for offset, left in enumerate(ids):
            left_path = directories[left]
            for right in ids[offset + 1:]:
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

    redundant = set()
    for (left, right), total in pairs.items():
        for child, other in ((left, right), (right, left)):
            parent = parents[child]
            if parent and duplicate_counts[parent] == duplicate_counts[child]:
                broader = tuple(sorted((parent, other)))
                if pairs.get(broader) == total:
                    redundant.add(broader)

    for (left, right), (size, count) in sorted(
        pairs.items(), key=lambda item: (-item[1][0], -item[1][1],
                                         directories[item[0][0]], directories[item[0][1]])
    ):
        if count >= 2 and (left, right) not in redundant:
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


if __name__ == "__main__":
    main()
