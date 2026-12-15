# Output reference

`scan --format json` writes one report per file (a JSON array when several files are given,
or when a directory was given; an empty array when a directory held no HWP files).
`schema/report.schema.json` at the repository root is the contract. Fields are not removed
without a `schema_version` bump.

## Top level

| Field | Meaning |
|---|---|
| `schema_version` | `"1.0"` |
| `tool` | `{name, version}` |
| `file` | `name` (base name only), `path` (only for files found under a directory argument), `size`, `md5`, `sha1`, `sha256`, `format` (`hwp5 hwpx hwp3 ole zip pe empty unknown`), `extension_mismatch` |
| `verdict` | `clean`, `suspicious`, `malicious` or `unknown` |
| `max_severity` | highest finding severity, or `null` with no findings |
| `analysis` | see below |
| `findings` | list of findings, see below |
| `iocs` | see below |
| `objects` | every BinData object: `location`, `bindata_type` (`LINK EMBEDDING STORAGE`, or `null` for HWPX), `extension`, `compressed`, `stored_size`, `size`, `sha256` |

## analysis

| Field | Meaning |
|---|---|
| `complete` | false when body streams could not be read (password, distribution, DRM) or a limit stopped the work |
| `limits_hit` | `[{kind, location, detail}]`. Kinds: `file_size`, `stream_size`, `stream_decompressed`, `total_decompressed`, `entries`, `findings` (over 500), `timeout`, `cpu`, `memory` |
| `errors` | parse problems, as short strings. The scan never crashes on a bad file; problems land here. |
| `flags` | HWP5 FileHeader flags: `compressed`, `password`, `distribution`, `scripts`, `drm` (empty for HWPX) |
| `duration_ms` | wall time |
| `extracted` | only with `--extract`: file names written |

## Finding

| Field | Meaning |
|---|---|
| `id` | rule ID, for example `H5-001` (see RULES.md) |
| `title` | short English title |
| `severity` | after combination rules |
| `base_severity`, `combos` | present only when a combination rule touched the finding |
| `location` | stream or entry, for example `BinData/BIN0001.OLE` |
| `evidence` | rule-specific details. Strings from the file are clipped and URLs are defanged. Treat every string here as untrusted text. |
| `references` | source report URLs |

## iocs

| Field | Meaning |
|---|---|
| `hashes` | embedded payloads: `sha256`, `md5`, `sha1`, `name`, `kind` (`pe`, `script` (scripts and shortcuts), `eps`), `size` |
| `urls` | defanged (`hxxps://host[.]tld/path`) |
| `file_names` | embedded and linked file names |
| `paths` | source paths, temp paths, link targets |
| `metadata` | `author`, `last_saved_by` |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | clean |
| 1 | suspicious |
| 2 | malicious |
| 3 | `unknown` because of a parse error, unsupported format or an encrypted document |
| 4 | `unknown` because a size, count or time limit stopped the analysis |

With several files the exit code is the most severe one, in the order 2 > 1 > 4 > 3 > 0.

`--fail-on suspicious` exits 1 when any file has a medium or higher finding;
`--fail-on malicious` exits 1 only for a critical finding. Files that could not be analysed
still return 3 or 4, so a gateway can tell "bad" from "unknown".

## Other formats

- `--format text`: verdict line, findings, IOCs, for a terminal.
- `--format md`: the same as Markdown, for a ticket or chat.
- `--format sarif`: SARIF 2.1.0. One result per finding: `ruleId`, `level` (`error` for
  critical and high, `warning` for medium, `note` for low and info), the scanned file as
  `artifactLocation.uri` (relative to the current directory when it is under it, otherwise a
  `file:` URI), the stream or entry as a logical location, and `security-severity` for GitHub
  code scanning. Partial analyses appear as `toolExecutionNotifications`. Evidence in the
  message text is untrusted text from the file, as in JSON.
- `iocs --format csv`: one row per IOC. Cells that start with `= + - @`, a tab or a carriage return are prefixed with `'`
  so spreadsheets do not run them as formulas.
