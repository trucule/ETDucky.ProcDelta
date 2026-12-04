#!/usr/bin/env python3
"""Complexity gate: fail when any C# function is above the CCN limit.

Usage:  python tools/check-ccn.py [root] [--limit 15]
Needs:  pip install lizard   (CI pins the version)

lizard counts cyclomatic complexity per function. Its tokenizer treats a
backslash inside every string as an escape, which is wrong for C# verbatim
(@"..") and raw (\"\"\"..\"\"\") strings: one that ends in a backslash swallows
the code after it, hiding some functions and inventing others. So each file
is measured with those literals blanked out first. Line numbers are kept.
"""
import os
import sys

import lizard

SKIP_DIRS = {"bin", "obj", ".git", ".vs", "publish", "out", "StrykerOutput", "node_modules"}


def blank_verbatim_and_raw_strings(src):
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(src[i:j]); i = j; continue
        if src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(src[i:j]); i = j; continue
        k = i
        while k < n and src[k] == "$":
            k += 1
        if src.startswith('"""', k):
            q = k
            while q < n and src[q] == '"':
                q += 1
            close = '"' * (q - k)
            j = src.find(close, q)
            j = n if j < 0 else j + len(close)
            out.append('""' + "\n" * src[i:j].count("\n")); i = j; continue
        prefix = next((p for p in ('@"', '$@"', '@$"') if src.startswith(p, i)), None)
        if prefix:
            j = i + len(prefix)
            while j < n:
                if src[j] == '"':
                    if j + 1 < n and src[j + 1] == '"':
                        j += 2; continue
                    j += 1; break
                j += 1
            out.append('""' + "\n" * src[i:j].count("\n")); i = j; continue
        if c == "'":
            j = i + 3 if src.startswith("\\", i + 1) else i + 2
            if j < n and src[j] == "'":
                out.append(src[i:j + 1]); i = j + 1; continue
            out.append(c); i += 1; continue
        if c == '"':
            j = i + 1
            while j < n and src[j] != '"' and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            out.append(src[i:j + 1]); i = j + 1; continue
        out.append(c); i += 1
    return "".join(out)


def main(argv):
    limit = 15
    args = list(argv)
    if "--limit" in args:
        at = args.index("--limit")
        limit = int(args[at + 1])
        del args[at:at + 2]
    root = args[0] if args else "."

    over, functions, files = [], 0, 0
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            if not name.endswith(".cs"):
                continue
            path = os.path.join(folder, name)
            with open(path, encoding="utf-8-sig", errors="replace") as handle:
                code = blank_verbatim_and_raw_strings(handle.read())
            info = lizard.analyze_file.analyze_source_code(path, code)
            files += 1
            for fn in info.function_list:
                functions += 1
                if fn.cyclomatic_complexity > limit:
                    over.append((fn.cyclomatic_complexity, os.path.relpath(path, root), fn.start_line, fn.name))

    for ccn, path, line, fn_name in sorted(over, reverse=True):
        print(f"CCN {ccn}: {path}:{line} {fn_name}")
    print(f"{functions} functions in {files} files; {len(over)} above CCN {limit}.")
    return 1 if over else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
