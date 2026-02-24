# Advanced Port Scanner (Python + GUI)

This is a **threaded TCP port scanner** with a **Tkinter GUI** (Windows-friendly, no external dependencies).

## Features

- Scan **one or many targets**:
  - Hostnames: `example.com`
  - IPs: `192.168.1.10`
  - CIDR (capped for safety): `192.168.1.0/28`
- **Custom port expressions**: `22,80,443,1-1024`
- **Fast multithreaded scanning** with configurable timeout/workers
- Optional **service name resolution** and **banner grabbing**
- **Export results** to CSV or JSON
- **Stop** button (cancels the scan)

## Run

From this folder:

```bash
python app.py
```

## Notes (important)

- This scanner uses a standard **TCP connect scan** (no raw packets). It will work without admin rights.
- Only scan systems you **own** or have **explicit permission** to test (homework/lab environment).

