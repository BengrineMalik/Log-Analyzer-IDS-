#!/usr/bin/env python3
import re, csv, argparse, sys
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta


REQ_LIMIT = 20
BF_TIME = 60
BF_TRIES = 10
LOGIN_STUFF = ["/login", "/login.php", "/wp-login.php", "/signin", "/auth"]

def grab_time(txt):
    if not txt:
        return None
    try:
        return datetime.strptime(txt.split()[0], "%d/%b/%Y:%H:%M:%S")
    except:
        return None

def grab_bits(line):
    ip, when, path = None, None, None

    m = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
    if m: ip = m.group(1)

    m = re.search(r'\[([^\]]+)\]', line)
    if m: when = grab_time(m.group(1))

    m = re.search(r'"(GET|POST|PUT|DELETE|HEAD|OPTIONS)\s+([^\s]+)', line)
    if m: path = m.group(2)

    return ip, when, path

def count_ips(lines):
    hits = Counter()
    for row in lines:
        ip, _, _ = grab_bits(row)
        if ip:
            hits[ip] += 1
    return hits

def spot_bruteforce(lines, login_paths=None, win=60, tries=10):
    if not login_paths:
        login_paths = LOGIN_STUFF
    ip_hits = defaultdict(deque)
    flagged = defaultdict(list)

    for row in lines:
        ip, when, path = grab_bits(row)
        if not (ip and when and path):
            continue
        base = path.split("?")[0].lower()
        if any(base.endswith(lp) or lp in base for lp in login_paths):
            ip_hits[ip].append(when)
            cut = when - timedelta(seconds=win)
            while ip_hits[ip] and ip_hits[ip][0] < cut:
                ip_hits[ip].popleft()
            if len(ip_hits[ip]) >= tries:
                flagged[ip].append((ip_hits[ip][0], ip_hits[ip][-1], len(ip_hits[ip])))
    return flagged

def run_check(log_file, out_file, req_limit=REQ_LIMIT, bf_time=BF_TIME, bf_tries=BF_TRIES):
    try:
        with open(log_file, "r", encoding="utf-8", errors="ignore") as f:
            logs = [x.strip() for x in f if x.strip()]
    except:
        print("Couldn’t open file:", log_file)
        return False

    ip_counts = count_ips(logs)
    bf_sus = spot_bruteforce(logs, win=bf_time, tries=bf_tries)

    try:
        with open(out_file, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["IP", "Reqs", "Suspicious", "BFflags"])
            for ip, n in ip_counts.most_common():
                sus = "YES" if n > req_limit else "NO"
                w.writerow([ip, n, sus, len(bf_sus.get(ip, []))])
    except Exception as e:
        print("Error writing CSV:", e)
        return False

    print("Done, results saved to", out_file)

    noisy_ips = [ip for ip, n in ip_counts.items() if n > req_limit]
    if noisy_ips:
        print("IPs with too many reqs:")
        for ip in noisy_ips:
            print("-", ip, "->", ip_counts[ip])

    if bf_sus:
        print("Bruteforce suspects:")
        for ip, tries in bf_sus.items():
            for start, end, n in tries:
                print("-", ip, ":", n, "tries between", start, "and", end)

    return True

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--log", "-l", default="access.log")
    p.add_argument("--out", "-o", default="results.csv")
    p.add_argument("--threshold", "-t", type=int, default=REQ_LIMIT)
    p.add_argument("--bf-window", type=int, default=BF_TIME)
    p.add_argument("--bf-attempts", type=int, default=BF_TRIES)
    args = p.parse_args()

    if not run_check(args.log, args.out, args.threshold, args.bf_window, args.bf_attempts):
        sys.exit(1)

if __name__ == "__main__":
    main()
