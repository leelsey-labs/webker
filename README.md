# Webker

[한국어](README.ko.md)

Webker is a black-box security checker for IIS web servers after an upgrade. It sends real requests to the target with `curl`, judges each response against a 33-item checklist, and writes the results as a CSV table together with a review document and the raw packets, so that a person can confirm every verdict.

It uses the Python standard library only.

## Requirements

- Python 3.7 or later
- `curl` on `PATH`, built with compression support (libz, brotli or zstd), as `--compressed` is used

## Usage

```bash
python3 webker.py https://www.example.com/
```

For Korean output, run `webker_kr.py` instead. It holds only the Korean text and runs the checks from `webker.py`, so keep both files in the same folder.

```bash
python3 webker_kr.py https://www.example.com/
```

| Option | Description |
| --- | --- |
| `URL ...` | Target URL(s) |
| `-f`, `--file FILE` | File with one target URL per line (`#` starts a comment line) |
| `-o`, `--output PREFIX` | Output path prefix (default: `webker-<time>`) |
| `-k`, `--insecure` | Skip TLS verification |
| `-t`, `--timeout SECONDS` | Per-request timeout (default: 10) |
| `-d`, `--delay SECONDS` | Minimum interval between requests (default: 0) |

Exit status: `0` when no item is vulnerable, `1` when any item is vulnerable, `2` on a usage or setup error, `130` when interrupted.

## Output

One run writes these files under the output prefix:

| File | Content |
| --- | --- |
| `.csv` | The checklist table: `No`, `Check item`, `Result`, `Remarks / Evidence` (response numbers such as `#1~#89`) and `PoC` (curl commands to reproduce). One file per target when there are several. |
| `.review.md` | Review document: how to review, response chain, probes, each item's criterion and evidence, and the raw response headers at the end |
| `.http` | Every request and response in full: headers sent, raw response headers and body. Search for `\| #number ` to find a response cited in the table. |
| `.json` | All verdicts, findings and response records as structured data |

Set-Cookie values are masked in `.review.md` and `.json`, but the `.http` log keeps them unmasked. Handle it as sensitive and leave it out when sharing a report.

## Verdicts

| Code | Meaning |
| --- | --- |
| `PASS` | Not vulnerable |
| `FAIL` | Vulnerable |
| `REVIEW` | Manual review needed: cannot be concluded automatically |
| `N/A` | Not applicable |
| `ERROR` | The check could not be completed |

Automatic verdicts are a first pass. Confirm each one against its evidence and the raw response headers in `.review.md`.

## Checklist

### 1. HTTP response headers

| No | Check item |
| --- | --- |
| 1-1 | Server header discloses version (e.g. Microsoft-IIS/0.0) |
| 1-2 | X-Powered-By header exposed |
| 1-3 | X-AspNet-Version / X-AspNetMvc-Version header exposed |
| 1-4 | No clickjacking protection (X-Frame-Options / CSP frame-ancestors missing) |
| 1-5 | Content-Security-Policy not set |
| 1-6 | X-Content-Type-Options: nosniff missing |
| 1-7 | Strict-Transport-Security (HSTS) missing |
| 1-8 | Sensitive pages cacheable (Cache-Control / Pragma not set) |
| 1-9 | Referrer-Policy / Permissions-Policy missing |

### 2. Cookie settings

| No | Check item |
| --- | --- |
| 2-1 | Cookie Secure attribute not set |
| 2-2 | Cookie HttpOnly attribute not set (ASP.NET_SessionId, etc.) |
| 2-3 | Cookie SameSite attribute not set |
| 2-4 | Session cookie Path / Domain scope too broad |

### 3. Error/information disclosure

| No | Check item |
| --- | --- |
| 3-1 | Custom error pages not applied (YSOD, stack trace, source path or query exposed) |
| 3-2 | customErrors mode="Off" (detailed errors shown remotely) |
| 3-3 | IIS default 404 page shown for non-existent pages |
| 3-4 | Debug messages / internal server paths (C:\inetpub, etc.) exposed |
| 3-5 | Version / module information in 405 / 500 error bodies |

### 4. File/directory exposure

| No | Check item |
| --- | --- |
| 4-1 | Directory listing enabled |
| 4-2 | Backup/temporary files present (.bak, .back, .bck, .old, web.config.bak, ~, etc.) |
| 4-3 | web.config directly accessible |
| 4-4 | /.git, /.svn, /App_Data, /bin exposed |
| 4-5 | Source files downloadable (.cs / .config / .sql extension mapping) |
| 4-6 | Sample/default pages left (iisstart.htm, etc.) |

### 5. HTTP methods/protocol

| No | Check item |
| --- | --- |
| 5-1 | Risky methods listed in OPTIONS responses |
| 5-2 | PUT / DELETE / TRACE / WebDAV enabled |
| 5-3 | XST (Cross-Site Tracing) via TRACE |
| 5-4 | Host header injection / cache poisoning |
| 5-5 | Unused virtual directories present |

### 6. Authentication/session/access control

| No | Check item |
| --- | --- |
| 6-1 | Windows / anonymous authentication misconfigured |
| 6-2 | Admin/deployment paths exposed without access control (/admin, /manager, /elmah.axd, /trace.axd) |
| 6-3 | ELMAH / trace.axd information disclosure |
| 6-4 | Session fixation (session ID not reissued at login) |

The exact criterion for each item is in its function's docstring in `webker.py`, and is copied into `.review.md` and `.json`.

## Requests sent

Run Webker only against systems you are authorised to test.

- After following the main page's redirect chain, probes go only to the main page host (with or without `www`).
- Errors are triggered with non-existent paths, a request validation error (`?webker=<webker>`) and an arbitrary method (`WEBKER`).
- `PUT` carries `If-Match: *`, so a compliant server creates nothing; a file that is created anyway is deleted at once. `DELETE` targets only non-existent files.
- `TRACE`, `PROPFIND`, `OPTIONS`, random `Host` and `X-Forwarded-*` headers and an NTLM negotiate message without credentials are also sent. Each Host header probe carries a unique query so that no cache is poisoned.
- No login is performed. Session fixation (6-4) still needs a manual check across login.
- After three consecutive failed or rate-limited (429) requests, the remaining probes are skipped and reported as `ERROR`.

## License

Webker is released under the [MIT License](LICENSE).
