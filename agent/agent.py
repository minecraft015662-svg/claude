#!/usr/bin/env python3
"""VPanel node agent. Python 3 standard library only.

Connects OUT to the panel (no inbound port needed), reports CPU/RAM/disk and
runs the jobs the panel sends (console commands, reboot, password change).
Config: /etc/vpanel-agent.json  {"url": "...", "token": "..."}
"""
import json, os, subprocess, sys, threading, time, urllib.error, urllib.request

CONF = os.environ.get("VPANEL_AGENT_CONF", "/etc/vpanel-agent.json")
VERSION = 1
cfg = json.load(open(CONF))
URL, TOKEN = cfg["url"].rstrip("/"), cfg["token"]


def post(path, data, timeout=30):
    req = urllib.request.Request(URL + path, json.dumps(data).encode(),
                                 {"Content-Type": "application/json", "User-Agent": "vpanel-agent/%d" % VERSION})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def stats():
    def cpu():
        a = [int(x) for x in open("/proc/stat").readline().split()[1:]]
        time.sleep(0.4)
        b = [int(x) for x in open("/proc/stat").readline().split()[1:]]
        d = sum(b) - sum(a)
        return round(100 * (1 - (b[3] - a[3]) / d), 1) if d else 0
    m = {l.split(":")[0]: int(l.split()[1]) for l in open("/proc/meminfo")}
    s = os.statvfs("/")
    name = "Linux"
    try:
        name = [l.split("=", 1)[1].strip().strip('"') for l in open("/etc/os-release") if l.startswith("PRETTY_NAME")][0]
    except Exception:
        pass
    return dict(cpu=cpu(), ram=round(100 * (1 - m["MemAvailable"] / m["MemTotal"]), 1),
                disk=round(100 * (1 - s.f_bavail / s.f_blocks), 1), uptime=int(float(open("/proc/uptime").read().split()[0])),
                os=name, cores=os.cpu_count(), mem_mb=m["MemTotal"] // 1024, load=round(os.getloadavg()[0], 2))


def run_job(j):
    try:
        p = subprocess.run(j["cmd"], shell=True, input=j.get("stdin"), capture_output=True, text=True,
                           timeout=int(j.get("timeout") or 20))
        out, code = (p.stdout or "") + (p.stderr or ""), p.returncode
    except subprocess.TimeoutExpired:
        out, code = "command timed out\n", 124
    except Exception as e:
        out, code = "%s\n" % e, 1
    for _ in range(3):
        try:
            post("/agent/result", {"token": TOKEN, "id": j["id"], "out": out[-200000:], "code": code}, 20)
            return
        except Exception:
            time.sleep(2)


def main():
    print("vpanel-agent connecting to", URL, flush=True)
    while True:
        try:
            r = post("/agent/poll", {"token": TOKEN, "stats": stats(), "v": VERSION}, 40)
            for j in r.get("jobs", []):
                threading.Thread(target=run_job, args=(j,), daemon=True).start()
        except urllib.error.HTTPError as e:
            print("panel said HTTP", e.code, flush=True)
            time.sleep(30 if e.code == 403 else 5)
        except Exception as e:
            print("panel unreachable:", e, flush=True)
            time.sleep(5)


if __name__ == "__main__":
    main()
