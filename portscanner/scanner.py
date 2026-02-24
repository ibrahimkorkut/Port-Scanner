from __future__ import annotations

import dataclasses
import ipaddress
import queue
import socket
import threading
import time
from dataclasses import dataclass
from typing import Iterable, Iterator, List, Optional, Sequence


@dataclass(frozen=True)
class ScanConfig:
    timeout_seconds: float = 0.8
    workers: int = 300
    grab_banners: bool = True
    resolve_services: bool = True
    banner_bytes: int = 256
    http_probe: bool = True


@dataclass(frozen=True)
class PortResult:
    host: str
    port: int
    proto: str  # currently only "tcp"
    state: str  # "open" | "closed" | "filtered" | "error"
    service: str = ""
    banner: str = ""
    error: str = ""
    rtt_ms: Optional[int] = None


@dataclass(frozen=True)
class ScanEvent:
    kind: str  # "started" | "progress" | "result" | "host_done" | "done" | "error"
    host: str = ""
    scanned: int = 0
    total: int = 0
    result: Optional[PortResult] = None
    message: str = ""


_COMMON_HTTP_PORTS = {80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8888}


def parse_ports(text: str) -> List[int]:
    """
    Parse a ports expression like: "22,80,443,1-1024".
    Returns sorted unique ports in range [1, 65535].
    """
    t = (text or "").strip()
    if not t:
        raise ValueError("Port list is empty.")

    ports: set[int] = set()
    for part in t.replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            if not a.isdigit() or not b.isdigit():
                raise ValueError(f"Invalid port range: {part!r}")
            start, end = int(a), int(b)
            if start > end:
                start, end = end, start
            start = max(1, start)
            end = min(65535, end)
            for p in range(start, end + 1):
                ports.add(p)
        else:
            if not part.isdigit():
                raise ValueError(f"Invalid port: {part!r}")
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    if not ports:
        raise ValueError("No valid ports found.")
    return sorted(ports)


def expand_targets(text: str, max_hosts: int = 1024) -> List[str]:
    """
    Expand comma/space-separated targets. Supports:
      - hostnames (e.g. example.com)
      - IPv4/IPv6 (e.g. 192.168.1.10)
      - CIDR (e.g. 192.168.1.0/24) with safety cap
    """
    raw = (text or "").replace("\n", " ").replace("\t", " ").strip()
    if not raw:
        raise ValueError("Target is empty.")

    parts = [p for p in raw.replace(",", " ").split(" ") if p]
    out: List[str] = []

    for p in parts:
        if "/" in p:
            try:
                net = ipaddress.ip_network(p, strict=False)
            except ValueError as e:
                raise ValueError(f"Invalid CIDR target: {p}") from e

            hosts = list(net.hosts())
            if len(hosts) > max_hosts:
                raise ValueError(
                    f"CIDR expands to {len(hosts)} hosts (cap is {max_hosts}). "
                    f"Use a smaller network."
                )
            out.extend([str(h) for h in hosts])
        else:
            out.append(p)

    dedup: List[str] = []
    seen: set[str] = set()
    for h in out:
        if h not in seen:
            seen.add(h)
            dedup.append(h)
    return dedup


def _service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return ""


def _safe_decode(b: bytes) -> str:
    s = b.decode("utf-8", errors="replace")
    s = s.replace("\r", "\\r").replace("\n", "\\n")
    return s.strip()


def _grab_banner(sock: socket.socket, port: int, cfg: ScanConfig) -> str:
    sock.settimeout(min(0.6, max(0.2, cfg.timeout_seconds)))

    if cfg.http_probe and port in _COMMON_HTTP_PORTS:
        try:
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: x\r\n\r\n")
        except OSError:
            pass

    chunks: list[bytes] = []
    remaining = max(16, cfg.banner_bytes)
    start = time.perf_counter()
    while remaining > 0 and (time.perf_counter() - start) < 0.7:
        try:
            data = sock.recv(min(remaining, 256))
        except socket.timeout:
            break
        except OSError:
            break
        if not data:
            break
        chunks.append(data)
        remaining -= len(data)

    if not chunks:
        return ""
    return _safe_decode(b"".join(chunks)[: cfg.banner_bytes])


class PortScanner:
    def __init__(self) -> None:
        self._stop_evt = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def stop(self) -> None:
        self._stop_evt.set()

    @property
    def is_running(self) -> bool:
        t = self._thread
        return bool(t and t.is_alive())

    def start(
        self,
        *,
        targets: Sequence[str],
        ports: Sequence[int],
        cfg: ScanConfig,
        out_queue: "queue.Queue[ScanEvent]",
    ) -> None:
        if self.is_running:
            raise RuntimeError("Scan already running.")

        self._stop_evt.clear()
        self._thread = threading.Thread(
            target=self._run,
            args=(list(targets), list(ports), cfg, out_queue),
            daemon=True,
        )
        self._thread.start()

    def _run(
        self,
        targets: List[str],
        ports: List[int],
        cfg: ScanConfig,
        out_queue: "queue.Queue[ScanEvent]",
    ) -> None:
        try:
            for host in targets:
                if self._stop_evt.is_set():
                    break
                self._scan_one_host(host, ports, cfg, out_queue)
            out_queue.put(ScanEvent(kind="done"))
        except Exception as e:
            out_queue.put(ScanEvent(kind="error", message=str(e)))

    def _scan_one_host(
        self,
        host: str,
        ports: List[int],
        cfg: ScanConfig,
        out_queue: "queue.Queue[ScanEvent]",
    ) -> None:
        out_queue.put(ScanEvent(kind="started", host=host, total=len(ports)))

        try:
            # Resolve once per host for consistency; prefer IPv4 on Windows.
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
            infos.sort(key=lambda x: 0 if x[0] == socket.AF_INET else 1)
            family, _, _, _, sockaddr = infos[0]
            ip = sockaddr[0]
        except OSError as e:
            out_queue.put(ScanEvent(kind="error", host=host, message=f"Resolve failed: {e}"))
            out_queue.put(ScanEvent(kind="host_done", host=host))
            return

        q_ports: "queue.Queue[int]" = queue.Queue()
        for p in ports:
            q_ports.put(p)

        scanned = 0
        scanned_lock = threading.Lock()

        def worker() -> None:
            nonlocal scanned
            while not self._stop_evt.is_set():
                try:
                    port = q_ports.get_nowait()
                except queue.Empty:
                    return

                t0 = time.perf_counter()
                res = self._scan_tcp(ip=ip, host=host, family=family, port=port, cfg=cfg)
                t1 = time.perf_counter()

                if res.state == "open":
                    res2 = dataclasses.replace(res, rtt_ms=int((t1 - t0) * 1000))
                    out_queue.put(ScanEvent(kind="result", host=host, result=res2))

                with scanned_lock:
                    scanned += 1
                    out_queue.put(ScanEvent(kind="progress", host=host, scanned=scanned, total=len(ports)))

                q_ports.task_done()

        threads: list[threading.Thread] = []
        n = max(1, min(cfg.workers, len(ports)))
        for _ in range(n):
            t = threading.Thread(target=worker, daemon=True)
            t.start()
            threads.append(t)

        for t in threads:
            t.join()

        out_queue.put(ScanEvent(kind="host_done", host=host))

    def _scan_tcp(self, *, ip: str, host: str, family: int, port: int, cfg: ScanConfig) -> PortResult:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(cfg.timeout_seconds)

        try:
            code = sock.connect_ex((ip, port))
            if code != 0:
                return PortResult(host=host, port=port, proto="tcp", state="closed")

            service = _service_name(port) if cfg.resolve_services else ""
            banner = _grab_banner(sock, port, cfg) if cfg.grab_banners else ""
            return PortResult(
                host=host,
                port=port,
                proto="tcp",
                state="open",
                service=service,
                banner=banner,
            )
        except socket.timeout:
            return PortResult(host=host, port=port, proto="tcp", state="filtered")
        except OSError as e:
            return PortResult(host=host, port=port, proto="tcp", state="error", error=str(e))
        finally:
            try:
                sock.close()
            except OSError:
                pass
