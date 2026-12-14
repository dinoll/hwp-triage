# HWP5 and HWPX layout

Based on Hancom's public "한글 문서 파일 형식 5.0" document (revision 1.3) and public malware
reports. Lines marked **assumption** were built from public write-ups and checked only
against this project's own synthetic test files, not against real Hangul output.

## HWP5 (.hwp)

OLE compound file (CFB). Streams used by the scanner:

| Stream | Use |
|---|---|
| `FileHeader` | 256 bytes, signature `HWP Document File`. Property flags: bit 0 compressed, bit 1 password, bit 2 distribution, bit 3 scripts stored, bit 4 DRM, bit 7 signature, bit 8 certificate encryption, bit 10 certificate DRM |
| `DocInfo` | records with a 32-bit header (tag 10 bits, level 10 bits, size 12 bits; size `0xFFF` means a 32-bit size follows). `HWPTAG_BIN_DATA` (0x12) gives each object's type (LINK, EMBEDDING, STORAGE), compression and extension; LINK carries the linked paths |
| `BodyText/Section*` | body text, scanned as ASCII and UTF-16LE strings for paths and URLs |
| `BinData/*` | embedded objects |
| `Scripts/DefaultJScript`, `Scripts/JScriptVersion` | JScript macros |
| `DocOptions/_LinkDoc` | linked document path |
| `\x05HwpSummaryInformation` | property set: author (PID 4), last saved by (PID 8) |

Compressed streams are raw deflate (zlib `wbits=-15`). The scanner tries raw deflate first,
then zlib with a header, and otherwise reads the stream as stored and notes an error.

**Assumptions**

- BinData stream names look like `BIN0001.OLE` in real files, not `BinaryData0` as the format
  document writes. The scanner judges objects by the DocInfo type and magic bytes, not by name.
- A STORAGE object holds a short prefix (taken to be a 4-byte length) followed by a nested CFB.
  The scanner looks for the CFB signature in the first 64 bytes.
- The nested CFB's `\x01Ole10Native` stream follows the OLE packager layout: u32 size, u16
  flags, label, source path, u32, u32 temp-path length, temp path, u32 payload size, payload.
- In body text, link targets are found as strings that look like executable paths or `%TEMP%`
  paths. Hyperlink field records are not parsed in v0.1.

## HWPX (.hwpx)

ZIP. Known entries: `mimetype` (`application/hwp+zip`), `Contents/content.hpf`,
`Contents/header.xml`, `Contents/section*.xml`, `BinData/`.

- Container checks (paths, duplicates, encryption, mimetype, ratio) run before any entry is read.
- XML is never parsed in v0.1. Text entries are scanned with a regular expression for URLs,
  after XML namespace URIs are removed. An entry with a DOCTYPE is skipped and reported as
  HX-003, since a DOCTYPE is how entity-expansion attacks start.
- `BinData/` entries are checked for PE, EPS and nested OLE objects, like HWP5 BinData.
- Hyperlink and script element names are not yet checked against the OWPML specification,
  so HX-005 and HX-006 wait for v0.2.

## Limits (defaults)

| Limit | Value |
|---|---|
| Input file | 100 MB (`--max-size`) |
| One stream or entry, decompressed | 64 MB |
| All streams in one file, decompressed | 256 MB |
| Streams or entries | 10,000 |
| Wall time per file | 30 s (`--timeout`) |
| Memory per child (Linux only) | 2 GB address space |

The design asks for a stop when an entry's compression ratio exceeds 100x. v0.1 records the
ratio as HX-003 and keeps reading under the 64 MB and 256 MB caps instead, and only judges the
ratio on entries larger than 1 MiB. Small XML entries routinely compress more than 100x, and
the size caps already bound the work.

Each file is analysed in a child process (`multiprocessing`, spawn). On Linux and macOS the
child gets `RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_FSIZE=0` (it cannot write files) and no core
dumps. macOS does not enforce `RLIMIT_AS`, so the memory cap holds on Linux
only; on macOS the decompression caps and the wall-time limit bound memory use. On Windows
only the wall-time limit applies in v0.1.
