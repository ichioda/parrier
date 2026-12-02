---
name: insecure-file-uploads
description: Testing upload handling for extension bypass, content-type games, and traversal out of the storage directory
---

# Insecure File Uploads

An upload endpoint concentrates risk. Server-side code execution, persistent XSS, malware relay, storage takeover, and resource exhaustion all begin there. Modern stacks split the work across direct-to-cloud transfers, asynchronous processors, and CDNs, so authorization and validation have to survive every hop rather than the first one alone.

## Attack Surface

- Web, mobile, and API uploads; presigned direct-to-cloud flows (S3/GCS/Azure); resumable and multipart protocols (tus, S3 MPU)
- Image, document, and media pipelines (ImageMagick/GraphicsMagick, Ghostscript, ExifTool, PDF engines, office converters)
- Admin and bulk importers, archive intake (zip/tar), report and template uploads, rich text carrying attachments
- Anything that serves the result: the app, object storage, a CDN, email attachments, previews and thumbnails

## Reconnaissance

### Surface Map

Names to look for: upload, file, avatar, image, attachment, import, media, document, template. Direct-to-cloud flows take key, bucket, acl, Content-Type, Content-Disposition, x-amz-meta-*, cache-control as inputs. Resumable APIs pass through create/init → upload/chunk → complete/finalize, and metadata or headers may stay mutable until the last call. Background processors (thumbnails, PDF→image, virus-scan queues) decide timing and status transitions.

### Capability Probes

A tiny probe per claimed type is enough to start; compare Content-Type, Content-Disposition, and X-Content-Type-Options on download. Match magic bytes (JPEG/GIF/PNG headers) against the extension to learn whether extension or MIME sniffing decides. An SVG/HTML probe shows whether content renders inline (text/html or image/svg+xml) or arrives as an attachment. An archive probe containing nested traversal entries and symlinks reveals the extraction rules.

## Detection Channels

### Server Execution

Shell execution depends on the language. Config and handler files can enable it: .htaccess, .user.ini, web.config. Converters may evaluate templates or scripts themselves (ImageMagick/Ghostscript/ExifTool).

### Client Execution

SVG/HTML/JS served inline without proper headers gives stored XSS. PDF JavaScript and office macros inside previewers do the same.

### Header and Render

Without X-Content-Type-Options: nosniff, the browser sniffs its way to script. Establish whether Content-Type echoes the upload or comes from the server, and whether Content-Disposition is inline or attachment.

### Process Side Effects

AV/CDR can race the request or be missing. A background job that exposes the object before scanning finishes leaves a window. Password-protected archives evade scanning.

## Core Payloads

### Shells and Config Files

- PHP: a GIF polyglot (opening with GIF89a) followed by `<?php echo 1; ?>`, dropped where PHP executes
- .htaccess mapping extensions to code (AddType/AddHandler); .user.ini (auto_prepend/append_file) against PHP-FPM
- ASP/JSP equivalents where supported; IIS web.config to enable script execution

### Stored XSS

- SVG carrying onload/onerror handlers, served as image/svg+xml or text/html
- An HTML file with script, served as text/html or sniffed because nosniff was never set

### MIME Magic Polyglots

- Double extensions: avatar.jpg.php, report.pdf.html; mixed casing: .pHp, .PhAr
- When `.php`/`.asp`/`.jsp` are blocked outright, try the whole family; handlers usually cover it:
  - PHP: `.php3 .php4 .php5 .phtml .pht .shtml`; JSP: `.jspx .jspf .jsw`; ASP.NET: `.asa .cer .ashx`; Java: `.war`
- Magic-byte spoofing: a valid JPEG header with script behind it. Confirm the server inspects content instead of trusting extensions
- Detector/consumer differential: make the upload validator and the later parser disagree over type, structure, or validity
- Map the detector's scan window, recursion and nesting ceilings, maximum bytes inspected, recovery from invalid syntax, and how current its magic database is

**Byte-signature cheat sheet** (for spoofing and polyglot work): JPEG `FF D8 FF` · PNG `89 50 4E 47 0D 0A 1A 0A` · GIF `47 49 46 38` · PDF `25 50 44 46` · ZIP/DOCX/XLSX/APK `50 4B 03 04`

### Archive Attacks

- Zip Slip: entries holding `../../` break out of the extraction directory; a symlink inside the zip aimed past the target; archives nested in archives
- Zip bomb: compression ratios absurd enough to exhaust whatever processes them

### Toolchain Exploits

- Long-standing ImageMagick/GraphicsMagick vectors (policy.xml may blunt them): hand-built SVG/PS/EPS that reaches external commands or reads files
- Ghostscript handling PDF/PS with file operators (%pipe%)
- ExifTool metadata parsing bugs; EXIF/IPTC/XMP fields that are oversized or shaped

### Cloud Storage Vectors

- S3/GCS presigned uploads let the attacker choose Content-Type and Disposition. Set text/html or image/svg+xml and get inline rendering
- Public-read ACLs or loose bucket policies leave uploads world-readable
- Object key injection through user-controlled path prefixes
- Signed URL reuse and stale URLs; the bucket serves content without attachment or nosniff headers

## Advanced Techniques

### Resumable Multipart

Change metadata between init and complete, for example Content-Type or Disposition at finalize. Upload harmless chunks, then replace the last chunk or complete from another source.

### Filename and Path

Unicode homoglyphs, trailing dots or spaces, device names, and reserved characters slip past validators. Legacy stacks still fall to null-byte truncation; overlong paths and case-insensitive collisions overwrite existing files.

### Processing Races

Fetch the object right after upload, before AV/CDR finishes. Expensive conversions (huge images, deeply nested PDFs) keep that window open.

### Metadata Abuse

EXIF/XMP/IPTC blocks sized to trip parser flaws, and payloads in Office/PDF document properties that previewers render.

### Header Manipulation

Combine Content-Type with inline Content-Disposition. Poison a CDN cache whose keys omit Vary on Content-Type or Disposition.

## Bypass Techniques

### Validation Gaps

Checks only in the client are the common case, along with trust in JS or the browser-reported MIME. Multipart boundary part headers get taken at face value, extension allowlists run without content inspection behind them, one parser vets metadata or leading bytes while another consumes the whole file, and type-detection wrappers are assumed identical although they bundle different library or database versions.

### Evasion Tricks

Double extensions, mixed case, hidden dotfiles, extra dots (file..png), and long paths ending in an allowed suffix all slip past naive checks. So do multipart name/filename/path mismatches and duplicated parameters where the late one wins.

## Special Contexts

### Rich Text Editors

RTEs accept image and attachment uploads and embed links. Check the sanitization and the headers used to serve those uploads.

### Mobile Clients

Mobile SDKs sometimes emit nonstandard MIME or metadata, and servers occasionally accept client-side transformations on faith.

### Serverless and CDN

Direct-to-bucket uploads with Lambda/Workers doing post-processing push security decisions toward the frontend; verify they did not land there. Content cached by a CDN needs correct cache keys and headers.

## Testing Methodology

Chart the pipeline from browser through ingress, storage, processors, and serving, and write down where validation and auth sit. Enumerate accepted types, size ceilings, filename rules, storage keys, and which component serves the bytes. Capture URLs and headers from legitimate uploads as baselines. Map validators and consumers, identifying the detector/library/version and every later parser, converter, renderer, or browser context. Work the bypass families: extension, MIME/content-type, magic bytes, parser limits, polyglots, metadata, archive structure. Confirm execution by showing the object reaching a privileged consumer that executes it or renders active content.

## Validation

Show active content executing or rendering: a reachable web shell, or SVG/HTML that runs JS on view. Show the filter bypassed: the upload is accepted despite restrictions, evidenced on retrieval. Prove header weaknesses: inline rendering without nosniff, or a missing attachment disposition. Show a race or pipeline gap: access before AV/CDR runs, or extraction outside the intended directory. Hand over reproducible steps: the upload request/response plus follow-up access.

## False Positives

A file stored but never served, or always delivered as an attachment with strict nosniff, is not exploitable. Converters in locked-down sandboxes without external IO and script engines are safe. AV/CDR that catches and quarantines the payload, with pre-scan access impossible by design, closes the finding.

## Impact

Code execution lands on the application stack or the host running the media toolchain. Persistent XSS and session or token theft follow from served uploads. Malware distribution through public storage or a CDN brings brand and reputation damage. Overwrite and zip slip cause data loss or corruption; zip bombs cause availability loss.

## Pro Tips

Keep PoCs small: a tiny SVG/HTML for XSS, one line of PHP/ASP where it applies. Always record download response headers and the final MIME type, because browser behavior turns on them. Convert risky formats to safe renderings (SVG→PNG) instead of elaborate sanitization. In presigned flows, pin every header and object key server-side. Extract archives in a chroot/jail behind an explicit allowlist; drop symlinks and refuse traversal. Exercise finalize/complete steps of resumable flows, since validation often only fires at init. Check background processors with EICAR and tiny polyglots. If execution is out of reach, pivot to stored XSS or header-driven script execution. Confirm CDNs honor attachment and nosniff. Write down pipeline behavior per asset type. Reproduce detector/consumer mismatches on the deployed library versions; OS packages and language bindings can carry different limits.

## Summary

Upload security covers the entire pipeline. Keep type, size, and header rules tight, transform or strip active content, never execute or inline-render user-supplied files, and keep storage private behind controlled, signed access.
