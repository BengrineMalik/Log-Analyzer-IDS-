# Log Analyzer (IDS Light)

## Overview
This project is a lightweight Intrusion Detection System script written in Python.
It parses web server access logs, summarizes requests per IP, and highlights suspicious behaviour such as high request volume or rapid repeated attempts to login endpoints.

## Features
- Parse common access log lines and extract IP, timestamp, and request path
- Count requests per IP and mark IPs exceeding a threshold
- Detect potential brute-force attempts within a time window
- Export summary to CSV

## Requirements
- Python 3.7+

## Usage
1. Place an `access.log` file in the repository root or point to a log path.
2. Run:
```bash
python log_analyzer.py --log access.log --out results.csv
