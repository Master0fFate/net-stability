#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
import platform
import queue
import subprocess
import sys
import threading
import tkinter as tk
from importlib import import_module
from pathlib import Path
from tkinter import font, messagebox, ttk
from typing import Final, List, Optional

from modules.gui_measurements import PROBES, Measurements

_gui_commands = import_module("modules.net_stability_gui_commands")
COMMANDS = _gui_commands.COMMANDS
STAGE_LABELS = _gui_commands.STAGE_LABELS
STAGE_ORDER = _gui_commands.STAGE_ORDER
CommandSpec = _gui_commands.CommandSpec

APP_TITLE: Final = "Net Stability"
PROJECT_ROOT: Final = Path(__file__).resolve().parents[1]
SCRIPT_PATH: Final = PROJECT_ROOT / "net_stability.py"


def packaged_cli_path() -> Path:
    executable = Path(sys.executable)
    marker = "-gui-"
    if marker in executable.name:
        cli_name = executable.name.replace(marker, "-", 1)
    else:
        suffix = ".exe" if platform.system() == "Windows" else ""
        cli_name = f"net-stability{suffix}"
    bundle_root = Path(getattr(sys, "_MEIPASS", executable.parent))
    embedded = bundle_root / cli_name
    return embedded if embedded.is_file() else executable.with_name(cli_name)


def command_for(spec: CommandSpec) -> tuple[str, ...]:
    if getattr(sys, "frozen", False):
        return (str(packaged_cli_path()), *spec.args)
    return (sys.executable, str(SCRIPT_PATH), *spec.args)


def button_style_for(spec: CommandSpec) -> str:
    if spec.mutates:
        return "Danger.TButton"
    if spec.primary:
        return "Primary.TButton"
    return "TButton"


BG = "#edf2f8"
RAIL = "#122238"
PAPER = "#ffffff"
INK = "#162940"
MUTED = "#506683"
BLUE = "#145fbd"


class NetStabilityGui:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.events: queue.Queue[str | tuple[str, str]] = queue.Queue(maxsize=2048)
        self.stage_vars = {name: tk.StringVar(value="Waiting") for name in STAGE_ORDER}
        self.status_var = tk.StringVar(
            value="Ready to check the connection without changing settings"
        )
        self.buttons: List[ttk.Button] = []
        self.process: Optional[subprocess.Popen[str]] = None
        self.active_spec: Optional[CommandSpec] = None
        self.running = False
        self.cancel_requested = False

        self.root.title(APP_TITLE)
        self.root.geometry(
            f"{min(1024, root.winfo_screenwidth() - 40)}x{min(740, root.winfo_screenheight() - 96)}"
        )
        self.root.minsize(680, 560)
        self._configure_style()
        self._build()
        self.root.bind("<Control-l>", self._focus_log)
        if platform.system() == "Darwin":
            self.root.bind("<Command-l>", self._focus_log)
        self.root.protocol("WM_DELETE_WINDOW", self._close)

    def _configure_style(self) -> None:
        self.root.configure(bg=BG)
        self.family = font.nametofont("TkDefaultFont").actual("family")
        style = ttk.Style(self.root)
        style.theme_use("clam")
        for name, surface in (("", BG), ("Panel.", PAPER), ("Rail.", RAIL)):
            style.configure(name + "TFrame", background=surface)
            style.configure(
                name + "TLabel",
                background=surface,
                foreground=INK,
                font=(self.family, 10),
            )
        for name, surface, color, size, weight in (
            ("Brand", RAIL, "#f7fbff", 17, "bold"),
            ("Group", RAIL, "#afc2d5", 10, "normal"),
            ("Title", BG, INK, 18, "bold"),
            ("Lead", BG, MUTED, 10, "normal"),
            ("Heading", PAPER, INK, 12, "bold"),
            ("Meta", PAPER, MUTED, 10, "normal"),
            ("Result", PAPER, BLUE, 10, "bold"),
        ):
            style.configure(
                name + ".TLabel",
                background=surface,
                foreground=color,
                font=(self.family, size, weight),
            )
        for name, fill, hover, ink in (
            ("TButton", RAIL, "#29415b", "#f2f6fb"),
            ("Danger.TButton", RAIL, "#482e36", "#ffbcb3"),
            ("Primary.TButton", "#1766ce", "#145ab6", PAPER),
            ("Quiet.TButton", PAPER, "#e5eefa", BLUE),
            ("Stop.TButton", BG, "#e5eefa", INK),
        ):
            style.configure(
                name,
                background=fill,
                foreground=ink,
                borderwidth=0,
                anchor="center" if name != "TButton" else "w",
                font=(self.family, 10),
                padding=(12, 10),
                relief="flat",
                focusthickness=1,
                focuscolor=ink,
            )
            style.map(
                name,
                background=[("disabled", fill), ("active", hover)],
                foreground=[("disabled", "#8396ab")],
                relief=[("pressed", "flat")],
            )
        style.configure(
            "Activity.Horizontal.TProgressbar",
            troughcolor="#dce4ef",
            background=BLUE,
            borderwidth=0,
            lightcolor=BLUE,
            darkcolor=BLUE,
            thickness=4,
            arrowsize=4,
            bordercolor=BG,
        )

    def _build(self) -> None:
        # Keep every tool reachable on short screens and at high display scaling.
        viewport = tk.Canvas(self.root, bg=BG, highlightthickness=0)
        bar = ttk.Scrollbar(self.root, command=viewport.yview)
        side = ttk.Scrollbar(self.root, orient="horizontal", command=viewport.xview)
        viewport.configure(yscrollcommand=bar.set, xscrollcommand=side.set)
        viewport.grid(row=0, column=0, sticky="nsew")
        self.root.grid_rowconfigure(0, weight=1)
        self.root.grid_columnconfigure(0, weight=1)
        outer = ttk.Frame(viewport)
        body = viewport.create_window(0, 0, window=outer, anchor="nw")

        def resize(_event=None):
            w, h = viewport.winfo_width(), viewport.winfo_height()
            width = max(w, outer.winfo_reqwidth())
            height = max(h, outer.winfo_reqheight())
            viewport.itemconfigure(body, width=width, height=height)
            viewport.configure(scrollregion=(0, 0, width, height))
            if height > h:
                bar.grid(row=0, column=1, sticky="ns")
            else:
                bar.grid_remove()
            if width > w:
                side.grid(row=1, column=0, sticky="ew")
            else:
                side.grid_remove()

        viewport.bind("<Configure>", resize)
        outer.bind("<Configure>", resize)
        self.root.bind(
            "<MouseWheel>",
            lambda e: (
                viewport.yview_scroll(-1 if e.delta > 0 else 1, "units")
                if e.widget != self.log
                else None
            ),
        )
        for event, units in (("<Button-4>", -1), ("<Button-5>", 1)):
            self.root.bind(
                event,
                lambda e, delta=units: (
                    viewport.yview_scroll(delta, "units")
                    if e.widget != self.log
                    else None
                ),
            )

        rail = ttk.Frame(outer, style="Rail.TFrame", padding=(16, 24))
        rail.pack(side="left", fill="y")
        ttk.Label(rail, text=APP_TITLE, style="Brand.TLabel").pack(anchor="w", padx=8)
        ttk.Label(
            rail,
            text=platform.system().replace("Darwin", "macOS") + "  /  Local session",
            style="Group.TLabel",
        ).pack(anchor="w", padx=8, pady=(4, 24))
        self._build_tools(rail)
        main = ttk.Frame(outer, padding=24)
        main.pack(fill="both", expand=True)
        status = ttk.Frame(main)
        status.pack(fill="x")
        ttk.Label(status, text="Network diagnostics", style="Title.TLabel").pack(
            side="left"
        )
        self.cancel_button = ttk.Button(
            status,
            text="Stop task",
            command=self._cancel,
            style="Stop.TButton",
            state=tk.DISABLED,
        )
        self.cancel_button.pack(side="right")
        message = ttk.Label(
            main,
            textvariable=self.status_var,
            style="Lead.TLabel",
            wraplength=420,
            anchor="nw",
            width=1,
        )
        message.pack(fill="x", pady=(4, 12))
        message.bind(
            "<Configure>", lambda e: message.configure(wraplength=max(320, e.width))
        )
        self.activity = ttk.Progressbar(
            main, mode="determinate", style="Activity.Horizontal.TProgressbar"
        )
        self.activity.pack(fill="x", pady=(0, 16))
        self._build_chart(main)
        self._build_details(main)
        self.buttons[0].focus_set()

    def _build_tools(self, rail: ttk.Frame) -> None:
        groups = (
            ("", ("diagnose",)),
            ("Connection", ("verify", "link-quality", "router-diagnose")),
            ("System", ("repair-dns", "apply", "list-backups")),
        )
        for heading, commands in groups:
            if heading:
                ttk.Label(rail, text=heading, style="Group.TLabel").pack(
                    anchor="w", padx=12, pady=(24, 4)
                )
            for command in commands:
                for spec in COMMANDS:
                    if spec.args[0] != command:
                        continue
                    button = ttk.Button(
                        rail,
                        text=spec.label,
                        style=button_style_for(spec),
                        command=lambda item=spec: self._start(item),
                        takefocus=True,
                    )
                    button.pack(fill="x", pady=2)
                    self.buttons.append(button)
        ttk.Label(
            rail,
            style="Group.TLabel",
            wraplength=204,
            justify="left",
            text="Applying changes requires confirmation and creates a restore point.",
        ).pack(side="bottom", anchor="w", padx=12, pady=(20, 0))

    def _build_chart(self, main: ttk.Frame) -> None:
        panel = ttk.Frame(main, style="Panel.TFrame", padding=(20, 16))
        panel.pack(fill="x", pady=(0, 16))
        panel.columnconfigure(1, weight=1)
        ttk.Label(panel, text="Latency", style="Heading.TLabel").grid(
            row=0, column=0, columnspan=2, sticky="w"
        )
        self.phase = ttk.Label(panel, style="Meta.TLabel")
        self.phase.grid(row=0, column=2, columnspan=3, sticky="e")
        for col, title in enumerate(
            ("Probe", "", "Median", "95th pct.", "Loss / fail")
        ):
            ttk.Label(panel, text=title, style="Meta.TLabel").grid(
                row=1,
                column=col,
                sticky="w" if col == 0 else "e",
                pady=(16, 4),
                padx=(12 if col > 1 else 0, 0),
            )
        self.readings = {}
        for row, name in enumerate(PROBES, start=2):
            ttk.Label(panel, text=name, style="Panel.TLabel").grid(
                row=row, column=0, sticky="w", pady=8
            )
            canvas = tk.Canvas(
                panel, bg=PAPER, width=64, height=12, highlightthickness=0
            )
            canvas.grid(row=row, column=1, sticky="ew", padx=(16, 4))
            canvas.bind("<Configure>", self._draw_chart)
            labels = []
            for col in range(2, 5):
                label = ttk.Label(panel, style="Panel.TLabel", anchor="e", width=9)
                label.grid(row=row, column=col, sticky="e", padx=(12, 0))
                labels.append(label)
            self.readings[name] = (canvas, labels)
        self.caption = ttk.Label(panel, style="Meta.TLabel", width=1)
        self.caption.grid(row=6, column=0, columnspan=5, sticky="ew", pady=(12, 0))
        self.measurements = Measurements()
        self._draw_chart()

    def _draw_chart(self, _event=None) -> None:
        data = self.measurements
        self.phase.configure(text=data.phase)
        peak = max([p.median or 0 for p in data.probes.values()] + [1])
        for name, (canvas, labels) in self.readings.items():
            probe = data.probes.get(name)
            width = canvas.winfo_width()
            canvas.delete("all")
            canvas.create_rectangle(0, 3, width, 9, fill="#ecf1f7", outline="")
            if probe and probe.median is not None:
                canvas.create_rectangle(
                    0, 3, width * probe.median / peak, 9, fill=BLUE, outline=""
                )
            values = (probe.median, probe.p95, probe.failure) if probe else (None,) * 3
            for label, value, unit in zip(labels, values, (" ms", " ms", "%")):
                label.configure(text="—" if value is None else f"{value:.4g}{unit}")
        rates = "     ".join(
            f"{key}  {value:.4g} Mbps" for key, value in data.speeds.items()
        )
        self.caption.configure(
            text=rates
            or (
                "Bars compare medians. A dash means no reading."
                if data.probes
                else "Run diagnostics to measure response times and failures."
            )
        )

    def _build_details(self, main: ttk.Frame) -> None:
        panel = ttk.Frame(main, style="Panel.TFrame", padding=(20, 12))
        panel.pack(fill="both", expand=True)
        header = ttk.Frame(panel, style="Panel.TFrame")
        header.pack(fill="x", pady=(0, 8))
        self.heading = ttk.Label(header, text="Run progress", style="Heading.TLabel")
        self.heading.pack(side="left")
        self.log_visible = False
        self.log_toggle = ttk.Button(
            header, text="Show output", command=self._toggle_log, style="Quiet.TButton"
        )
        self.log_toggle.pack(side="right")
        self.stages = ttk.Frame(panel, style="Panel.TFrame")
        self.stages.pack(fill="both", expand=True)
        self.stages.columnconfigure(1, weight=1)
        for index, name in enumerate(STAGE_ORDER):
            self.stages.rowconfigure(index, weight=1)
            ttk.Label(self.stages, text=f"{index + 1:02}", style="Meta.TLabel").grid(
                row=index, column=0, padx=(0, 16), pady=6
            )
            ttk.Label(self.stages, text=STAGE_LABELS[name], style="Panel.TLabel").grid(
                row=index, column=1, sticky="w"
            )
            state = self.stage_vars[name]
            label = ttk.Label(self.stages, textvariable=state, style="Meta.TLabel")
            label.grid(row=index, column=2, sticky="e")
            state.trace_add(
                "write",
                lambda *_, s=state, l=label: l.configure(
                    foreground={
                        "Complete": "#107059",
                        "Running": BLUE,
                        "Needs attention": "#ab3428",
                    }.get(s.get(), MUTED)
                ),
            )
        self.log_frame = ttk.Frame(panel, style="Panel.TFrame")
        self.log = tk.Text(
            self.log_frame,
            height=8,
            width=1,
            bg=RAIL,
            fg="#e5eefb",
            insertbackground=PAPER,
            relief="flat",
            wrap="word",
            padx=12,
            pady=12,
            font="TkFixedFont",
            state="disabled",
            takefocus=True,
        )
        scroll = ttk.Scrollbar(self.log_frame, command=self.log.yview)
        self.log.configure(yscrollcommand=scroll.set)
        self.log.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    def _toggle_log(self) -> None:
        self.log_visible = not self.log_visible
        self.heading.configure(
            text="Command output" if self.log_visible else "Run progress"
        )
        self.log_toggle.configure(
            text="Show progress" if self.log_visible else "Show output"
        )
        hidden, visible = (
            (self.stages, self.log_frame)
            if self.log_visible
            else (self.log_frame, self.stages)
        )
        hidden.pack_forget()
        visible.pack(fill="both", expand=True)

    def _focus_log(self, _event) -> None:
        if not self.log_visible:
            self._toggle_log()
        self.log.focus_set()

    def _close(self) -> None:
        if self.running:
            if self.active_spec and self.active_spec.cancellable:
                self._cancel()
            else:
                self.status_var.set(
                    "Wait for the repair and restore point to finish before closing."
                )
            return
        self.root.destroy()

    def _start(self, spec: CommandSpec) -> None:
        if self.running:
            self._write_log("A task is already running.\n")
            return
        if spec.confirmation and not messagebox.askyesno(
            spec.label,
            spec.confirmation,
            parent=self.root,
        ):
            self.status_var.set(f"{spec.label} cancelled")
            return
        self.active_spec = spec
        self.running = True
        self.cancel_requested = False
        self._set_controls_state(tk.DISABLED)
        cancel_state = tk.NORMAL if spec.cancellable else tk.DISABLED
        self.cancel_button.configure(state=cancel_state)
        self.activity.configure(mode="indeterminate")
        self.activity.start(50)
        self.status_var.set(spec.description)
        self._reset_stages()
        self.log.configure(state=tk.NORMAL)
        self.log.delete("1.0", tk.END)
        self.log.yview_moveto(0)
        self.log.configure(state=tk.DISABLED)
        thread = threading.Thread(target=self._run_command, args=(spec,), daemon=True)
        thread.start()
        self.root.after(32, self._drain_events)

    def _run_command(self, spec: CommandSpec) -> None:
        command = command_for(spec)
        self.events.put(f"$ {' '.join(command)}\n")
        self.events.put("STAGE:check:Running")
        env = dict(os.environ)
        env["PYTHONUNBUFFERED"] = "1"
        return_code = 1
        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
            )
            self.process = process
            assert process.stdout is not None
            if self.cancel_requested and spec.cancellable and process.poll() is None:
                process.terminate()
            # Keep arbitrary CLI text separate from control events.
            for line in process.stdout:
                self.events.put(("output", line))
                self._infer_stage(line)
            return_code = process.wait()
        except OSError as exc:
            self.events.put(f"Unable to start the task: {exc}\n")
        finally:
            self.events.put(
                "STAGE:done:Complete"
                if return_code == 0
                else "STAGE:done:Needs attention"
            )
            self.events.put(f"\nFinished with exit code {return_code}.\n")
            self.events.put(f"DONE:{return_code}:{spec.label}")

    def _cancel(self) -> None:
        active_spec = self.active_spec
        process = self.process
        if (
            not self.running
            or (active_spec is not None and not active_spec.cancellable)
            or (process is not None and process.poll() is not None)
        ):
            return
        self.cancel_requested = True
        self.status_var.set("Stopping task…")
        if process is not None:
            process.terminate()
        self._write_log("\nStop requested.\n")

    def _infer_stage(self, line: str) -> None:
        lowered = line.lower()
        audit_markers = (
            "collecting",
            "measurement summary",
            "capability matrix",
            "m-lab",
            "ndt7",
            "verification status",
            "router-side diagnosis",
            "pressure-point interpretation",
        )
        system_markers = (
            "wi-fi",
            "ethernet",
            "link inspector",
            "adapter",
            "networkmanager",
            "dns policy",
            "resolver",
            "route",
            "proxy",
            "vpn",
        )
        if any(marker in lowered for marker in audit_markers):
            self.events.put("STAGE:check:Complete")
            self.events.put("STAGE:audit:Running")
        if any(marker in lowered for marker in system_markers):
            self.events.put("STAGE:check:Complete")
            self.events.put("STAGE:system:Running")
        if "backup created" in lowered or "restore point" in lowered:
            self.events.put("STAGE:backup:Complete")
        if "report saved" in lowered or "restored" in lowered:
            self.events.put("STAGE:done:Complete")

    def _drain_events(self) -> None:
        lines = []
        changed = False
        for _ in range(256):
            try:
                event = self.events.get_nowait()
            except queue.Empty:
                break
            if isinstance(event, tuple):
                _, line = event
                lines.append(line)
                changed |= self.measurements.feed(line)
                continue
            if event.startswith("DONE:"):
                _, return_code, label = event.split(":", 2)
                self.running = False
                self.process = None
                self.active_spec = None
                self.activity.stop()
                self.activity.configure(mode="determinate", value=0)
                self.cancel_button.configure(state=tk.DISABLED)
                succeeded = return_code == "0"
                self._finalize_stages(succeeded, self.cancel_requested)
                if self.cancel_requested:
                    self.status_var.set("Task stopped")
                elif succeeded:
                    self.status_var.set(f"{label} complete")
                else:
                    self.status_var.set(f"{label} needs attention")
                if (
                    not self.cancel_requested
                    and not self.log_visible
                    and (
                        not succeeded
                        or not (self.measurements.probes or self.measurements.speeds)
                    )
                ):
                    self._toggle_log()
                self.cancel_requested = False
                self._set_controls_state(tk.NORMAL)
                continue
            if event.startswith("STAGE:"):
                parts = event.strip().split(":", 2)
                if len(parts) == 3:
                    _, stage, value = parts
                    if (
                        stage in self.stage_vars
                        and self.stage_vars[stage].get() != value
                    ):
                        self.stage_vars[stage].set(value)
                continue
            lines.append(event)
        if lines:
            self._write_log("".join(lines))
        if changed:
            self._draw_chart()
        if self.running:
            self.root.after(40 if self.events.empty() else 1, self._drain_events)

    def _reset_stages(self) -> None:
        self.measurements = Measurements()
        self._draw_chart()
        if self.log_visible:
            self._toggle_log()
        for name in STAGE_ORDER:
            self.stage_vars[name].set("Waiting")

    def _finalize_stages(self, succeeded: bool, cancelled: bool) -> None:
        for value in self.stage_vars.values():
            current = value.get()
            if current == "Complete":
                continue
            if cancelled:
                value.set("Stopped" if current == "Running" else "Not reached")
            elif succeeded:
                value.set("Complete" if current == "Running" else "Not needed")
            else:
                value.set("Needs attention" if current == "Running" else "Not reached")
        self.stage_vars["done"].set(
            "Stopped" if cancelled else "Complete" if succeeded else "Needs attention"
        )

    def _write_log(self, text: str) -> None:
        self.log.configure(state=tk.NORMAL)
        follow = self.log.yview()[1] >= 0.999 or not self.log_visible
        self.log.insert(tk.END, text)
        if int(self.log.index("end-1c").split(".")[0]) > 5000:
            self.log.delete("1.0", "end-5000lines")
        if follow:
            self.log.see(tk.END)
        self.log.configure(state=tk.DISABLED)

    def _set_controls_state(self, state: str) -> None:
        for button in self.buttons:
            button.configure(state=state)


def smoke_check() -> int:
    cli_target = packaged_cli_path() if getattr(sys, "frozen", False) else SCRIPT_PATH
    if not cli_target.is_file():
        print(f"Missing CLI entry point: {cli_target}", file=sys.stderr)
        return 1
    primary = [command.label for command in COMMANDS if command.primary]
    tools = [command.label for command in COMMANDS if not command.primary]
    print(f"{APP_TITLE} GUI smoke check passed on {platform.system()}.")
    print(f"Primary action: {', '.join(primary)}")
    print(f"Tools: {', '.join(tools)}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Launch the Net Stability desktop UI.")
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="verify GUI assets without opening a window",
    )
    args = parser.parse_args()
    if args.smoke:
        return smoke_check()
    root = tk.Tk()
    NetStabilityGui(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
