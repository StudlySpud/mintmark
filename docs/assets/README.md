# Mintmark logo

| File | Use |
|---|---|
| `mintmark-lockup.svg`, `mintmark-lockup-dark.svg` | Logo with the wordmark, for the README and pages |
| `mintmark-logo.svg`, `mintmark-logo-dark.svg` | Logo alone: the signed receipt with its coin pinned at the corner |
| `mintmark-icon.svg`, `mintmark-icon-dark.svg` | The coin alone, for favicons, avatars and anything under about 48 px |

The `-dark` files are for dark backgrounds.

- **Colour:** ink `#1F4D3F` on paper `#F7F6F2`; on dark backgrounds, ink `#D3E4DA` and text `#E6EDF3`.
- **Type:** the wordmark and the coin's M are IBM Plex Sans SemiBold, converted to outlines, so
  the files need no font. IBM Plex is licensed under the SIL Open Font License 1.1.

## The coin's edge

The 64 ticks inside the coin's rim are the first 128 bits of SHA-256 of the word `mintmark`.
Each tick has one of four lengths, so it carries two bits, from 00 (shortest) to 11 (longest).
Start at the gap by the dot at the top, read clockwise, and every two ticks make one hex digit:

```text
55da 5f6f 4ebe 5dd2 1a10 ff39 cd6b e5a7
```

A hash cannot be read back to the word, only checked: `printf %s mintmark | sha256sum` and
compare. That is the same idea `mintmark verify` applies to receipts.

## Regenerating

```sh
pip install fonttools
python3 make-logo.py path/to/IBMPlexSans-SemiBold.ttf
```

The script writes all six files beside itself, and the same font gives the same files.
