from __future__ import annotations

import queue
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from portscanner.exporter import export_results_csv, export_results_json
from portscanner.scanner import PortResult, PortScanner, ScanConfig, ScanEvent, expand_targets, parse_ports


_PROFILE_PORTS: dict[str, str] = {
    "Common (quick)": "21-23,25,53,67,68,69,80,110,111,123,135,137-139,143,161,389,443,445,465,587,636,993,995,1433,1521,2049,3306,3389,5432,5900,6379,8080,8443,9200,27017",
    "Top 100": "7,9,13,20-23,25,37,53,67,68,69,80,81,82,83,84,85,88,89,110,111,113,119,123,135,137-139,143,161,179,199,389,427,443,444,445,465,513,514,515,543,544,548,554,587,631,636,646,873,902,989,990,993,995,1025-1033,1080,1194,1433,1521,1723,2049,2082,2083,2086,2087,2095,2096,2375,2376,3128,3306,3389,3690,4000,4444,5060,5432,5672,5900,5985,6379,6667,7001,8000,8008,8080,8081,8443,8888,9000,9090,9200,9418,9999,11211,27017",
    "1-1024": "1-1024",
}


class App(ttk.Frame):
    def __init__(self, master: tk.Tk) -> None:
        super().__init__(master, padding=12)
        self.master.title("Advanced Port Scanner (TCP)")
        self.master.minsize(980, 620)

        self._scanner = PortScanner()
        self._q: "queue.Queue[ScanEvent]" = queue.Queue()
        self._results: list[PortResult] = []

        self._build_ui()
        self._set_running(False)
        self.after(50, self._poll_events)

    def _build_ui(self) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)

        input_frame = ttk.LabelFrame(self, text="Scan settings", padding=10)
        input_frame.grid(row=0, column=0, sticky="ew")
        input_frame.columnconfigure(1, weight=1)
        input_frame.columnconfigure(3, weight=1)

        ttk.Label(input_frame, text="Targets").grid(row=0, column=0, sticky="w")
        self.var_targets = tk.StringVar(value="127.0.0.1")
        ttk.Entry(input_frame, textvariable=self.var_targets).grid(row=0, column=1, columnspan=3, sticky="ew", padx=(8, 0))

        ttk.Label(input_frame, text="Profile").grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.var_profile = tk.StringVar(value="Common (quick)")
        profile = ttk.Combobox(
            input_frame,
            textvariable=self.var_profile,
            values=list(_PROFILE_PORTS.keys()),
            state="readonly",
            width=18,
        )
        profile.grid(row=1, column=1, sticky="w", padx=(8, 0), pady=(8, 0))
        profile.bind("<<ComboboxSelected>>", lambda _e: self._apply_profile())

        ttk.Label(input_frame, text="Ports").grid(row=1, column=2, sticky="w", padx=(16, 0), pady=(8, 0))
        self.var_ports = tk.StringVar(value=_PROFILE_PORTS[self.var_profile.get()])
        ttk.Entry(input_frame, textvariable=self.var_ports).grid(row=1, column=3, sticky="ew", padx=(8, 0), pady=(8, 0))

        ttk.Label(input_frame, text="Timeout (s)").grid(row=2, column=0, sticky="w", pady=(8, 0))
        self.var_timeout = tk.StringVar(value="0.8")
        ttk.Entry(input_frame, textvariable=self.var_timeout, width=10).grid(row=2, column=1, sticky="w", padx=(8, 0), pady=(8, 0))

        ttk.Label(input_frame, text="Workers").grid(row=2, column=2, sticky="w", padx=(16, 0), pady=(8, 0))
        self.var_workers = tk.StringVar(value="300")
        ttk.Entry(input_frame, textvariable=self.var_workers, width=10).grid(row=2, column=3, sticky="w", padx=(8, 0), pady=(8, 0))

        opts = ttk.Frame(input_frame)
        opts.grid(row=3, column=0, columnspan=4, sticky="ew", pady=(10, 0))

        self.var_services = tk.BooleanVar(value=True)
        self.var_banners = tk.BooleanVar(value=True)
        self.var_http_probe = tk.BooleanVar(value=True)
        ttk.Checkbutton(opts, text="Resolve service names", variable=self.var_services).grid(row=0, column=0, sticky="w")
        ttk.Checkbutton(opts, text="Grab banners", variable=self.var_banners).grid(row=0, column=1, sticky="w", padx=(16, 0))
        ttk.Checkbutton(opts, text="HTTP probe on common web ports", variable=self.var_http_probe).grid(row=0, column=2, sticky="w", padx=(16, 0))

        btns = ttk.Frame(self)
        btns.grid(row=1, column=0, sticky="ew", pady=(10, 8))
        btns.columnconfigure(6, weight=1)

        self.btn_start = ttk.Button(btns, text="Start scan", command=self._on_start)
        self.btn_stop = ttk.Button(btns, text="Stop", command=self._on_stop)
        self.btn_clear = ttk.Button(btns, text="Clear results", command=self._on_clear)
        self.btn_csv = ttk.Button(btns, text="Export CSV", command=self._on_export_csv)
        self.btn_json = ttk.Button(btns, text="Export JSON", command=self._on_export_json)

        self.btn_start.grid(row=0, column=0, sticky="w")
        self.btn_stop.grid(row=0, column=1, sticky="w", padx=(8, 0))
        self.btn_clear.grid(row=0, column=2, sticky="w", padx=(8, 0))
        self.btn_csv.grid(row=0, column=3, sticky="w", padx=(16, 0))
        self.btn_json.grid(row=0, column=4, sticky="w", padx=(8, 0))

        self.var_status = tk.StringVar(value="Ready.")
        ttk.Label(btns, textvariable=self.var_status).grid(row=0, column=6, sticky="e")

        prog = ttk.Frame(self)
        prog.grid(row=3, column=0, sticky="ew", pady=(8, 0))
        prog.columnconfigure(0, weight=1)
        self.var_progress = tk.IntVar(value=0)
        self.pb = ttk.Progressbar(prog, maximum=1000, variable=self.var_progress)
        self.pb.grid(row=0, column=0, sticky="ew")
        self.var_progress_text = tk.StringVar(value="")
        ttk.Label(prog, textvariable=self.var_progress_text).grid(row=0, column=1, sticky="e", padx=(10, 0))

        results_frame = ttk.LabelFrame(self, text="Open ports", padding=10)
        results_frame.grid(row=2, column=0, sticky="nsew")
        results_frame.rowconfigure(0, weight=1)
        results_frame.columnconfigure(0, weight=1)

        cols = ("host", "port", "proto", "service", "rtt_ms", "banner")
        self.tree = ttk.Treeview(results_frame, columns=cols, show="headings", selectmode="browse")
        self.tree.heading("host", text="Host")
        self.tree.heading("port", text="Port")
        self.tree.heading("proto", text="Proto")
        self.tree.heading("service", text="Service")
        self.tree.heading("rtt_ms", text="RTT (ms)")
        self.tree.heading("banner", text="Banner")

        self.tree.column("host", width=170, anchor="w")
        self.tree.column("port", width=70, anchor="e")
        self.tree.column("proto", width=60, anchor="center")
        self.tree.column("service", width=120, anchor="w")
        self.tree.column("rtt_ms", width=80, anchor="e")
        self.tree.column("banner", width=520, anchor="w")

        y = ttk.Scrollbar(results_frame, orient="vertical", command=self.tree.yview)
        x = ttk.Scrollbar(results_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=y.set, xscrollcommand=x.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        y.grid(row=0, column=1, sticky="ns")
        x.grid(row=1, column=0, sticky="ew", pady=(8, 0))

        hint = ttk.Label(
            self,
            text="Only scan systems you own or have explicit permission to test.",
            foreground="#666",
        )
        hint.grid(row=4, column=0, sticky="w", pady=(10, 0))

        self.pack(fill="both", expand=True)

    def _apply_profile(self) -> None:
        prof = self.var_profile.get()
        ports = _PROFILE_PORTS.get(prof)
        if ports:
            self.var_ports.set(ports)

    def _set_running(self, running: bool) -> None:
        state_run = "disabled" if running else "normal"
        state_stop = "normal" if running else "disabled"
        self.btn_start.configure(state=state_run)
        self.btn_stop.configure(state=state_stop)
        self.btn_clear.configure(state=state_run)
        self.btn_csv.configure(state="normal" if (not running and self._results) else "disabled")
        self.btn_json.configure(state="normal" if (not running and self._results) else "disabled")

    def _on_clear(self) -> None:
        self._results.clear()
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.var_status.set("Cleared.")
        self._set_running(False)

    def _cfg_from_ui(self) -> ScanConfig:
        try:
            timeout = float(self.var_timeout.get().strip())
            if timeout <= 0:
                raise ValueError
        except ValueError:
            raise ValueError("Timeout must be a positive number (e.g. 0.8).")

        try:
            workers = int(self.var_workers.get().strip())
            if workers < 1 or workers > 3000:
                raise ValueError
        except ValueError:
            raise ValueError("Workers must be an integer in [1, 3000].")

        return ScanConfig(
            timeout_seconds=timeout,
            workers=workers,
            grab_banners=bool(self.var_banners.get()),
            resolve_services=bool(self.var_services.get()),
            http_probe=bool(self.var_http_probe.get()),
        )

    def _on_start(self) -> None:
        if self._scanner.is_running:
            return

        try:
            targets = expand_targets(self.var_targets.get())
            ports = parse_ports(self.var_ports.get())
            cfg = self._cfg_from_ui()
        except Exception as e:
            messagebox.showerror("Invalid input", str(e))
            return

        self._results.clear()
        for item in self.tree.get_children():
            self.tree.delete(item)

        self.var_status.set(f"Scanning {len(targets)} host(s), {len(ports)} port(s) each…")
        self.var_progress.set(0)
        self.var_progress_text.set("")
        self._set_running(True)

        try:
            self._scanner.start(targets=targets, ports=ports, cfg=cfg, out_queue=self._q)
        except Exception as e:
            self._set_running(False)
            messagebox.showerror("Could not start", str(e))

    def _on_stop(self) -> None:
        if self._scanner.is_running:
            self._scanner.stop()
            self.var_status.set("Stopping…")

    def _on_export_json(self) -> None:
        if not self._results:
            return
        path = filedialog.asksaveasfilename(
            title="Export JSON",
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                export_results_json(self._results, f)
            messagebox.showinfo("Exported", f"Saved JSON to:\n{path}")
        except Exception as e:
            messagebox.showerror("Export failed", str(e))

    def _on_export_csv(self) -> None:
        if not self._results:
            return
        path = filedialog.asksaveasfilename(
            title="Export CSV",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8", newline="") as f:
                export_results_csv(self._results, f)
            messagebox.showinfo("Exported", f"Saved CSV to:\n{path}")
        except Exception as e:
            messagebox.showerror("Export failed", str(e))

    def _poll_events(self) -> None:
        try:
            while True:
                ev = self._q.get_nowait()
                self._handle_event(ev)
        except queue.Empty:
            pass
        finally:
            self.after(60, self._poll_events)

    def _handle_event(self, ev: ScanEvent) -> None:
        if ev.kind == "started":
            self._host_total = max(1, ev.total)
            self._host_scanned = 0
            self.var_progress_text.set(f"{ev.host}: 0 / {ev.total}")
            self.var_status.set(f"Scanning {ev.host}…")
            return

        if ev.kind == "progress":
            total = max(1, ev.total)
            pct = int((ev.scanned / total) * 1000)
            self.var_progress.set(min(1000, max(0, pct)))
            self.var_progress_text.set(f"{ev.host}: {ev.scanned} / {ev.total}")
            return

        if ev.kind == "result" and ev.result:
            r = ev.result
            self._results.append(r)
            self.tree.insert(
                "",
                "end",
                values=(
                    r.host,
                    r.port,
                    r.proto,
                    r.service,
                    "" if r.rtt_ms is None else r.rtt_ms,
                    r.banner,
                ),
            )
            return

        if ev.kind == "host_done":
            self.var_status.set(f"Finished {ev.host}.")
            return

        if ev.kind == "error":
            if ev.host:
                self.var_status.set(f"Error on {ev.host}: {ev.message}")
            else:
                self.var_status.set(f"Error: {ev.message}")
            return

        if ev.kind == "done":
            self.var_status.set(f"Done. Open ports found: {len(self._results)}")
            self.var_progress_text.set("Done.")
            self.var_progress.set(1000)
            self._set_running(False)
            return

    def destroy(self) -> None:
        try:
            self._scanner.stop()
        except Exception:
            pass
        super().destroy()


def main() -> None:
    root = tk.Tk()
    style = ttk.Style()
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()

