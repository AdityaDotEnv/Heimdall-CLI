# Forensic case study (disk)

- Generated: 2026-10-04T05:51:00.452242+00:00
- Image: synthetic FAT16, 33554432 bytes (reproducible via `scripts/forensics_case_study.py`)
- Note: synthetic evidence, generated to validate the forensics path end to end; not a real incident.

## Planted evidence

- Deleted file: `exfil_2026Q3.zip`
- Recently-opened shortcut: `/recent/opened-exfil.lnk`
- Browser history DB: `/History (3 urls, 2 malicious)`

## Recovered by DiskForensicsClient

| category | recovered |
| --- | --- |
| deleted files | 1 |
| recently accessed | 1 |
| browser history | 3 |
| usb artifacts | 0 |
| **total** | **5** |

### Browser history recovered

- http://malware-c2.example/gate.php (c2 panel) @ 2025-04-06T08:00:00+00:00
- https://pastebin.example/raw/stolen (exfil dump) @ 2025-04-06T08:00:50+00:00
- https://www.google.com/ (Google) @ 2025-04-05T04:13:20+00:00

