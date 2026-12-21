# The secrets index, `mintmark.index` (verify's check 11)

One file per folder of secrets listing each secret file under it with its content hash, so a
deploy tool that watches files sees a rotation. `mintmark index`, `mint`, `move`, `rekey`,
`seal` and `accept` (for a deletion) keep it; `verify`'s check 11 checks it.

```text
myapp/MYAPP_DATA_KEY.env.sops 9f2c4b1a7e6d5c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1de41a
myapp/MYAPP_JWT_SECRET.env.sops 41d0...
```

- One line per secret file (any SOPS file: minted, sealed or hand-written, any format) under the
  index's folder, at any depth: the path relative to that folder with `/` separators, one space,
  the content hash (for a dotenv file, as a receipt's [content hash](secret-file.md); SHA-256 of the whole file otherwise), LF.
- Sorted bytewise by path. No header, comments, blank lines or trailing spaces. An empty folder
  gives an empty file. UTF-8, at most 1 MiB: a command that would write a larger one fails, says so
  and leaves the previous index.
- A file's index is the one in its nearest ancestor folder. An index inside the
  folder of another index fails check 11.
- Not signed; derived. `mintmark index [<folder> ...]` rewrites it from the files; with no
  argument, every index in the repository is rewritten.

## Check 11 (verify, render)

Fails, naming each problem and the fix `mintmark index <folder>`, when an index: lists a path
that is not a secret file under its folder; misses one; gives a stale hash; is unsorted or
malformed; or is nested inside another index's folder. A folder with secret files and no index
is not a failure, except with `--base` when the change deletes an index the base has while its
folder still holds secret files that no other index in the change lists (restore it or run
`mintmark index <folder>`). Removing the index with every secret file under it passes, and so
does moving it to another folder level, with the new index added in the same change; then point
the deploy tool (for Komodo, the stack's `config_files`) at the new path. A secret file whose path an index cannot list (a space,
a backslash, a control or non-ASCII character) fails, naming the file and saying to rename it.

## Commands that keep it current

`mint` (creating it where none exists, R6), `move` (both hosts; where the destination has no
index, one is made in the same place relative to the files as the source's), `edit`, `seal`
(a newly sealed file joins its index), `rekey` (a dotenv file's hash leaves out its recipients,
so its line does not change; a re-keyed file of another format has a new whole-file hash, so its
line does), `seal --minted` (no change: same content), `accept` for a deleted forbidden secret
(the deleted file leaves its index). Each prints `updated <index>` for an index
it changed.
