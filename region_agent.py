#!/usr/bin/env python3
"""PyMonitor Tech 4.1 lightweight regional HTTP probe agent.
Run one copy in each real region. It polls the central PyMonitor instance.
"""
import os, time, socket, logging
import requests

CENTRAL_URL = os.environ.get("PYMONITOR_URL", "").rstrip("/")
REGION = os.environ.get("PYMONITOR_REGION", "").lower()
TOKEN = os.environ.get("PYMONITOR_AGENT_TOKEN", "")
INTERVAL = max(60, int(os.environ.get("PYMONITOR_AGENT_INTERVAL", "60")))
TIMEOUT_CAP = max(3, int(os.environ.get("PYMONITOR_AGENT_TIMEOUT", "15")))
VALID = {"sg", "jp", "us", "de", "fr", "au"}
logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("pymonitor-region-agent")


def probe(job):
    started = time.perf_counter()
    try:
        response = requests.get(job["url"], timeout=min(TIMEOUT_CAP, max(3, int(job.get("timeout_seconds", 12)))),
                                allow_redirects=True, headers={"User-Agent": "PyMonitor-Tech-Region-Agent/4.1"}, stream=True)
        # Read a small first chunk only; TTFB-like response measurement, not full body download.
        next(response.iter_content(chunk_size=1), b"")
        elapsed = round((time.perf_counter() - started) * 1000, 2)
        code = response.status_code
        response.close()
        ok = 200 <= code < 400
        return {"monitor_id": job["id"], "status": "up" if ok else "down", "response_time": elapsed,
                "status_code": code, "message": f"HTTP {code}"}
    except requests.RequestException as exc:
        return {"monitor_id": job["id"], "status": "down", "response_time": round((time.perf_counter()-started)*1000,2),
                "status_code": None, "message": type(exc).__name__}


def main():
    if not CENTRAL_URL or not TOKEN or REGION not in VALID:
        raise SystemExit("Set PYMONITOR_URL, PYMONITOR_REGION (sg/jp/us/de/fr/au), PYMONITOR_AGENT_TOKEN")
    headers = {"Authorization": "Bearer " + TOKEN}
    while True:
        started = time.monotonic()
        try:
            r = requests.get(CENTRAL_URL + "/api/region/jobs", params={"region": REGION, "version": "4.1"}, headers=headers, timeout=15)
            r.raise_for_status()
            jobs = r.json().get("jobs", [])
            results = [probe(job) for job in jobs]
            posted = requests.post(CENTRAL_URL + "/api/region/result", json={"region": REGION, "agent_version": "4.1", "results": results}, headers=headers, timeout=20)
            posted.raise_for_status()
            log.info("region=%s checked=%d", REGION, len(results))
        except Exception as exc:
            log.warning("poll cycle failed: %s", type(exc).__name__)
        time.sleep(max(1, INTERVAL - (time.monotonic()-started)))

if __name__ == "__main__": main()
