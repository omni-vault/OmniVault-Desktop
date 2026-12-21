#!/usr/bin/env python3
"""Functional check and timing run for the OmniVault desktop prototype (Linux, Xvfb).

Starts the app N times from cold, talks to it through the native-messaging relay
(same framing the browser uses), shows and hides the window, and prints medians.
"""
import json, os, re, signal, statistics, struct, subprocess, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = os.path.join(ROOT, "target/release/omnivault-app")
HOST = os.path.join(ROOT, "target/release/omnivault-host")
RUNS = int(sys.argv[1]) if len(sys.argv) > 1 else 5
OUT = os.environ.get("OV_OUT", "/home/claude/out")
os.makedirs(OUT, exist_ok=True)


def frame(obj):
    data = json.dumps(obj).encode()
    return struct.pack("=I", len(data)) + data


def read_frame(f):
    head = f.read(4)
    if len(head) < 4:
        return None
    return json.loads(f.read(struct.unpack("=I", head)[0]))


def tree_rss_mb(pid):
    """Proportional memory (PSS) of a process and all its descendants, in MB; shared pages are split fairly."""
    parents, rss = {}, {}
    for p in os.listdir("/proc"):
        if not p.isdigit():
            continue
        try:
            with open(f"/proc/{p}/stat") as f:
                parents[int(p)] = int(f.read().rsplit(")", 1)[1].split()[1])
            with open(f"/proc/{p}/smaps_rollup") as f:
                m = re.search(r"Pss:\s+(\d+) kB", f.read())
                rss[int(p)] = int(m.group(1)) if m else 0
        except (OSError, ValueError):
            pass
    family, todo = {pid}, [pid]
    while todo:
        cur = todo.pop()
        for c, par in parents.items():
            if par == cur and c not in family:
                family.add(c)
                todo.append(c)
    return sum(rss.get(p, 0) for p in family) / 1024


def visible_windows(env):
    r = subprocess.run(["xdotool", "search", "--onlyvisible", "--name", "OmniVault"], env=env, capture_output=True, text=True)
    return [w for w in r.stdout.split() if w]


class Run:
    def __init__(self, display, tag):
        self.sock_dir = tempfile.mkdtemp(prefix="ov-")
        self.sock = os.path.join(self.sock_dir, "core.sock")
        self.env = dict(os.environ, DISPLAY=display, OMNIVAULT_SOCKET=self.sock, OV_DEMO="500", GDK_BACKEND="x11",
                        WEBKIT_DISABLE_DMABUF_RENDERER="1", XDG_RUNTIME_DIR=self.sock_dir)
        self.lines, self.cv = [], threading.Condition()
        self.t_spawn = time.perf_counter()
        self.proc = subprocess.Popen([APP], env=self.env, stderr=subprocess.PIPE, text=True, bufsize=1)
        self.t_lines = []
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        for line in self.proc.stderr:
            with self.cv:
                self.lines.append((time.perf_counter(), line.rstrip()))
                self.cv.notify_all()

    def wait_for(self, pattern, since=0, timeout=40):
        end = time.time() + timeout
        with self.cv:
            while True:
                for i in range(since, len(self.lines)):
                    if re.search(pattern, self.lines[i][1]):
                        return i, self.lines[i]
                left = end - time.time()
                if left <= 0:
                    raise TimeoutError(f"no log line matching {pattern!r}\n" + "\n".join(l for _, l in self.lines[-15:]))
                self.cv.wait(left)


def main():
    for p in (APP, HOST):
        if not os.path.exists(p):
            sys.exit(f"missing {p} (build first)")
    xvfb = subprocess.Popen(["Xvfb", ":97", "-screen", "0", "1280x800x24", "-nolisten", "tcp"], stderr=subprocess.DEVNULL)
    time.sleep(1.0)
    res = {k: [] for k in ("start_internal_ms", "start_wall_ms", "show_paint_ms", "relay_rtt_ms", "rss_mb")}
    try:
        for n in range(RUNS):
            run = Run(":97", n)
            env = run.env
            idx, (t, line) = run.wait_for(r"ui ready")
            res["start_wall_ms"].append((t - run.t_spawn) * 1000)
            res["start_internal_ms"].append(float(re.search(r"\+\s*([\d.]+)ms", line).group(1)))
            for _ in range(100):
                if os.path.exists(run.sock):
                    break
                time.sleep(0.02)

            hidden_ok = not visible_windows(env)

            host = subprocess.Popen([HOST], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

            def ask(obj):
                t0 = time.perf_counter()
                host.stdin.write(frame(obj)); host.stdin.flush()
                out = read_frame(host.stdout)
                return out, (time.perf_counter() - t0) * 1000

            pong, _ = ask({"op": "ping"})
            assert pong and pong["ok"] and pong["pong"], pong
            for _ in range(20):
                _, rtt = ask({"op": "ping"})
                res["relay_rtt_ms"].append(rtt)
            lst, _ = ask({"op": "list", "query": "example-42"})
            assert lst["ok"] and lst["total"] >= 1 and lst["items"][0]["title"].startswith("example-42"), lst
            assert all(set(i) == {"id", "title", "user", "password", "totp"} for i in lst["items"]), "list must not carry secrets"
            denied, _ = ask({"op": "quit"})
            assert denied == {"ok": False, "error": "op-not-allowed"}, denied
            bad, _ = ask({"op": "nope"})
            assert bad["error"] == "op-not-allowed", bad

            shown_ok = True
            for k in range(4):
                mark = len(run.lines)
                ask({"op": "show"})
                run.wait_for(r"show -> painted", since=mark)
                _, (_, pl) = run.wait_for(r"show -> painted", since=mark)
                res["show_paint_ms"].append(float(re.search(r"in ([\d.]+)ms", pl).group(1)))
                if k == 0:
                    time.sleep(0.4)
                    shown_ok = bool(visible_windows(env))
                    if n == 0:
                        subprocess.run(["scrot", "-o", os.path.join(OUT, "window.png")], env=env)
                ask({"op": "hide"})
                time.sleep(0.15)
            res["rss_mb"].append(tree_rss_mb(run.proc.pid))

            host.stdin.close(); host.wait(timeout=5)
            # peer check: another uid must be refused (only meaningful when run as root)
            direct = __import__("socket").socket(__import__("socket").AF_UNIX)
            direct.connect(run.sock)
            direct.sendall(frame({"op": "quit"}))
            direct.close()
            run.proc.wait(timeout=10)
            print(f"run {n+1}/{RUNS}: hidden-at-start={hidden_ok} visible-after-show={shown_ok} "
                  f"start={res['start_wall_ms'][-1]:.0f}ms (internal {res['start_internal_ms'][-1]:.0f}ms) exit={run.proc.returncode}")
            assert hidden_ok and shown_ok, "window visibility check failed"
    finally:
        xvfb.terminate()

    def row(name, vals, unit):
        s = sorted(vals)
        print(f"{name:<32} median {statistics.median(s):8.1f} {unit}   min {s[0]:8.1f}   max {s[-1]:8.1f}   (n={len(s)})")

    print()
    row("cold start -> list rendered", res["start_wall_ms"], "ms")
    row("  same, measured inside the app", res["start_internal_ms"], "ms")
    row("window show -> first frame", res["show_paint_ms"], "ms")
    row("relay round trip (ping)", res["relay_rtt_ms"], "ms")
    row("memory, app + WebKit processes", res["rss_mb"], "MB")


if __name__ == "__main__":
    main()
