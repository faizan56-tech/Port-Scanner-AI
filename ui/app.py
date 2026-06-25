# =============================================================================
# FILE: ui/app.py
# PURPOSE: Complete GUI for the Port Scanner using customtkinter.
#          This file handles ALL visual elements and user interaction.
#          It imports PortScanner from core/scanner.py but knows nothing
#          about sockets or threads — pure Separation of Concerns.
# =============================================================================

import customtkinter as ctk
import threading
import socket
from datetime import datetime

# Import our core scanning engine and data from the core package
from core.scanner import PortScanner, PORT_PRESETS, get_service_name


# =============================================================================
# GLOBAL APPEARANCE SETTINGS
# These must be set BEFORE creating any CTk widget.
# =============================================================================

ctk.set_appearance_mode("dark")          # "dark", "light", or "system"
ctk.set_default_color_theme("blue")      # "blue", "green", or "dark-blue"


# =============================================================================
# MAIN APPLICATION CLASS
# =============================================================================

class PortScannerApp(ctk.CTk):
    """
    The main application window.
    Inherits from ctk.CTk which is the customtkinter equivalent of tk.Tk().

    Layout (top to bottom):
    ┌─────────────────────────────────────┐
    │           HEADER / TITLE            │
    ├─────────────────────────────────────┤
    │         TARGET INPUT FRAME          │  ← IP, Port Preset, Custom Range
    ├─────────────────────────────────────┤
    │         CONTROL BUTTONS             │  ← Start, Stop, Clear
    ├─────────────────────────────────────┤
    │          PROGRESS BAR               │
    ├─────────────────────────────────────┤
    │         STATUS BAR                  │  ← Live status messages
    ├─────────────────────────────────────┤
    │         RESULTS TEXTBOX             │  ← Scrollable output
    ├─────────────────────────────────────┤
    │          STATS BAR                  │  ← Open ports count + time
    └─────────────────────────────────────┘
    """

    def __init__(self):
        super().__init__()

        # -----------------------------------------------------------------
        # WINDOW CONFIGURATION
        # -----------------------------------------------------------------
        self.title("🔍 Port Scanner — BSAI InfoSec Project")
        self.geometry("850x720")
        self.minsize(700, 600)
        self.resizable(True, True)

        # Center the window on screen when launched
        self._center_window()

        # -----------------------------------------------------------------
        # STATE VARIABLES
        # -----------------------------------------------------------------
        self.scanner = PortScanner()          # Our core scanning engine
        self.scan_start_time = None           # For calculating elapsed time
        self.open_port_count = 0              # Running count of open ports
        self.total_ports_to_scan = 0          # Total ports queued for scan

        # StringVar / IntVar — tkinter observable variables (auto-update UI)
        self.target_var   = ctk.StringVar(value="")
        self.preset_var   = ctk.StringVar(value="Common Ports (Top 40)")
        self.start_port_var = ctk.StringVar(value="1")
        self.end_port_var   = ctk.StringVar(value="1024")
        self.status_var   = ctk.StringVar(value="Ready. Enter a target IP and press Start.")

        # -----------------------------------------------------------------
        # BUILD THE FULL UI
        # -----------------------------------------------------------------
        self._build_header()
        self._build_input_frame()
        self._build_control_buttons()
        self._build_progress_section()
        self._build_results_area()
        self._build_stats_bar()

        # -----------------------------------------------------------------
        # GRID WEIGHTS — makes the results area expand when window resizes
        # -----------------------------------------------------------------
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(4, weight=1)   # Row 4 = results area expands

    # =========================================================================
    # UI BUILDER METHODS — each method builds one visual section
    # =========================================================================

    def _center_window(self):
        """Centers the application window on the user's screen."""
        self.update_idletasks()
        width  = 850
        height = 720
        x = (self.winfo_screenwidth()  // 2) - (width  // 2)
        y = (self.winfo_screenheight() // 2) - (height // 2)
        self.geometry(f"{width}x{height}+{x}+{y}")

    # -------------------------------------------------------------------------

    def _build_header(self):
        """
        Builds the top title banner.
        """
        header_frame = ctk.CTkFrame(self, fg_color=("#1a1a2e", "#0d0d1a"), corner_radius=10)
        header_frame.grid(row=0, column=0, padx=15, pady=(15, 5), sticky="ew")
        header_frame.grid_columnconfigure(0, weight=1)

        # App title
        ctk.CTkLabel(
            header_frame,
            text="🔍  TCP Port Scanner",
            font=ctk.CTkFont(family="Courier New", size=26, weight="bold"),
            text_color="#00d4ff"
        ).grid(row=0, column=0, pady=(15, 2))

        # Subtitle
        ctk.CTkLabel(
            header_frame,
            text="Information Security Term Project  |  BSAI  |  Python + Sockets",
            font=ctk.CTkFont(size=11),
            text_color="gray"
        ).grid(row=1, column=0, pady=(0, 12))

    # -------------------------------------------------------------------------

    def _build_input_frame(self):
        """
        Builds the target input section:
        - Target IP / Hostname text field
        - Port preset dropdown (Common Ports, All Ports, etc.)
        - Custom port range fields (only visible when "Custom Range" selected)
        """
        input_frame = ctk.CTkFrame(self, corner_radius=10)
        input_frame.grid(row=1, column=0, padx=15, pady=5, sticky="ew")
        input_frame.grid_columnconfigure((0, 1, 2, 3), weight=1)

        # --- Row label ---
        ctk.CTkLabel(
            input_frame,
            text="TARGET CONFIGURATION",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#00d4ff"
        ).grid(row=0, column=0, columnspan=4, padx=15, pady=(12, 5), sticky="w")

        # --- Target IP Input ---
        ctk.CTkLabel(
            input_frame, text="Target IP / Hostname:",
            font=ctk.CTkFont(size=12)
        ).grid(row=1, column=0, padx=(15, 5), pady=5, sticky="w")

        self.target_entry = ctk.CTkEntry(
            input_frame,
            textvariable=self.target_var,
            placeholder_text="e.g., 192.168.1.1 or scanme.nmap.org",
            width=280,
            height=35,
            font=ctk.CTkFont(family="Courier New", size=12)
        )
        self.target_entry.grid(row=1, column=1, columnspan=2, padx=5, pady=5, sticky="ew")

        # Bind Enter key to start scan
        self.target_entry.bind("<Return>", lambda e: self._on_start_clicked())

        # --- Port Preset Dropdown ---
        ctk.CTkLabel(
            input_frame, text="Port Preset:",
            font=ctk.CTkFont(size=12)
        ).grid(row=2, column=0, padx=(15, 5), pady=5, sticky="w")

        self.preset_dropdown = ctk.CTkOptionMenu(
            input_frame,
            variable=self.preset_var,
            values=list(PORT_PRESETS.keys()) + ["Custom Range"],
            command=self._on_preset_changed,
            width=280,
            height=35,
            font=ctk.CTkFont(size=12),
            fg_color="#1f538d",
            button_color="#1a4a7a",
        )
        self.preset_dropdown.grid(row=2, column=1, columnspan=2, padx=5, pady=5, sticky="ew")

        # --- Custom Range Frame (hidden by default) ---
        self.custom_range_frame = ctk.CTkFrame(input_frame, fg_color="transparent")
        self.custom_range_frame.grid(row=3, column=0, columnspan=4, padx=10, pady=(0, 10), sticky="ew")
        self.custom_range_frame.grid_columnconfigure((0,1,2,3,4,5), weight=1)

        ctk.CTkLabel(
            self.custom_range_frame, text="Start Port:",
            font=ctk.CTkFont(size=12)
        ).grid(row=0, column=0, padx=(5, 2), sticky="e")

        self.start_port_entry = ctk.CTkEntry(
            self.custom_range_frame,
            textvariable=self.start_port_var,
            width=90, height=32,
            font=ctk.CTkFont(family="Courier New", size=12)
        )
        self.start_port_entry.grid(row=0, column=1, padx=5)

        ctk.CTkLabel(
            self.custom_range_frame, text="End Port:",
            font=ctk.CTkFont(size=12)
        ).grid(row=0, column=2, padx=(10, 2), sticky="e")

        self.end_port_entry = ctk.CTkEntry(
            self.custom_range_frame,
            textvariable=self.end_port_var,
            width=90, height=32,
            font=ctk.CTkFont(family="Courier New", size=12)
        )
        self.end_port_entry.grid(row=0, column=3, padx=5)

        # Hide custom range until user selects "Custom Range"
        self.custom_range_frame.grid_remove()

    # -------------------------------------------------------------------------

    def _build_control_buttons(self):
        """
        Builds the Start / Stop / Clear control buttons.
        """
        btn_frame = ctk.CTkFrame(self, fg_color="transparent")
        btn_frame.grid(row=2, column=0, padx=15, pady=5, sticky="ew")
        btn_frame.grid_columnconfigure((0, 1, 2, 3), weight=1)

        # START button
        self.start_btn = ctk.CTkButton(
            btn_frame,
            text="▶  Start Scan",
            command=self._on_start_clicked,
            height=42,
            font=ctk.CTkFont(size=14, weight="bold"),
            fg_color="#1a6b3a",
            hover_color="#145c30",
            corner_radius=8
        )
        self.start_btn.grid(row=0, column=0, padx=(0, 5), sticky="ew")

        # STOP button
        self.stop_btn = ctk.CTkButton(
            btn_frame,
            text="⛔  Stop Scan",
            command=self._on_stop_clicked,
            height=42,
            font=ctk.CTkFont(size=14, weight="bold"),
            fg_color="#8b1a1a",
            hover_color="#6b1414",
            corner_radius=8,
            state="disabled"              # Disabled until a scan starts
        )
        self.stop_btn.grid(row=0, column=1, padx=5, sticky="ew")

        # CLEAR button
        self.clear_btn = ctk.CTkButton(
            btn_frame,
            text="🗑  Clear Results",
            command=self._on_clear_clicked,
            height=42,
            font=ctk.CTkFont(size=13),
            fg_color="#3a3a3a",
            hover_color="#2a2a2a",
            corner_radius=8
        )
        self.clear_btn.grid(row=0, column=2, padx=5, sticky="ew")

        # COPY button
        self.copy_btn = ctk.CTkButton(
            btn_frame,
            text="📋  Copy Results",
            command=self._on_copy_clicked,
            height=42,
            font=ctk.CTkFont(size=13),
            fg_color="#3a3a3a",
            hover_color="#2a2a2a",
            corner_radius=8
        )
        self.copy_btn.grid(row=0, column=3, padx=(5, 0), sticky="ew")

    # -------------------------------------------------------------------------

    def _build_progress_section(self):
        """
        Builds the progress bar and live status message label.
        """
        progress_frame = ctk.CTkFrame(self, fg_color="transparent")
        progress_frame.grid(row=3, column=0, padx=15, pady=(5, 0), sticky="ew")
        progress_frame.grid_columnconfigure(0, weight=1)

        # Live status text (updates during scan)
        self.status_label = ctk.CTkLabel(
            progress_frame,
            textvariable=self.status_var,
            font=ctk.CTkFont(size=12),
            text_color="#aaaaaa",
            anchor="w"
        )
        self.status_label.grid(row=0, column=0, sticky="ew", pady=(0, 4))

        # Progress bar (indeterminate mode during scan)
        self.progress_bar = ctk.CTkProgressBar(
            progress_frame,
            mode="indeterminate",       # Spins continuously (we don't know exact % done)
            height=8,
            corner_radius=4,
            progress_color="#00d4ff"
        )
        self.progress_bar.grid(row=1, column=0, sticky="ew", pady=(0, 5))
        self.progress_bar.set(0)        # Start at 0 (invisible)

    # -------------------------------------------------------------------------

    def _build_results_area(self):
        """
        Builds the scrollable results text box where open ports are displayed.
        """
        results_frame = ctk.CTkFrame(self, corner_radius=10)
        results_frame.grid(row=4, column=0, padx=15, pady=5, sticky="nsew")
        results_frame.grid_columnconfigure(0, weight=1)
        results_frame.grid_rowconfigure(1, weight=1)

        # Section label
        ctk.CTkLabel(
            results_frame,
            text="SCAN RESULTS",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#00d4ff"
        ).grid(row=0, column=0, padx=15, pady=(10, 5), sticky="w")

        # The main output textbox — scrollable, monospace font
        self.results_textbox = ctk.CTkTextbox(
            results_frame,
            font=ctk.CTkFont(family="Courier New", size=12),
            corner_radius=8,
            wrap="none",                 # No word wrap — keeps table alignment clean
            fg_color="#0d1117",
            text_color="#e6edf3",
            scrollbar_button_color="#2d2d2d"
        )
        self.results_textbox.grid(row=1, column=0, padx=10, pady=(0, 10), sticky="nsew")

        # Insert welcome message
        self._insert_welcome_message()

    # -------------------------------------------------------------------------

    def _build_stats_bar(self):
        """
        Builds the bottom statistics bar showing open port count and elapsed time.
        """
        stats_frame = ctk.CTkFrame(self, fg_color=("#1a1a1a", "#111111"), corner_radius=8, height=35)
        stats_frame.grid(row=5, column=0, padx=15, pady=(0, 12), sticky="ew")
        stats_frame.grid_columnconfigure((0, 1, 2), weight=1)
        stats_frame.grid_propagate(False)

        # Open ports count
        self.open_ports_label = ctk.CTkLabel(
            stats_frame,
            text="Open Ports: 0",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#00ff88"
        )
        self.open_ports_label.grid(row=0, column=0, padx=15, sticky="w")

        # Scan engine info
        ctk.CTkLabel(
            stats_frame,
            text="Engine: TCP Connect Scan  |  Threads: 100",
            font=ctk.CTkFont(size=11),
            text_color="gray"
        ).grid(row=0, column=1, sticky="")

        # Elapsed time
        self.time_label = ctk.CTkLabel(
            stats_frame,
            text="Time: --",
            font=ctk.CTkFont(size=11),
            text_color="#aaaaaa"
        )
        self.time_label.grid(row=0, column=2, padx=15, sticky="e")

    # =========================================================================
    # EVENT HANDLERS — called when user clicks buttons or changes inputs
    # =========================================================================

    def _on_preset_changed(self, choice: str):
        """
        Called when the user changes the port preset dropdown.
        Shows/hides the custom range input fields.
        """
        if choice == "Custom Range":
            self.custom_range_frame.grid()     # Show custom fields
        else:
            self.custom_range_frame.grid_remove()  # Hide custom fields

    # -------------------------------------------------------------------------

    def _on_start_clicked(self):
        """
        Called when the Start button is clicked (or Enter is pressed).
        Validates input, resolves the port list, then kicks off the scan.
        """

        # --- 1. Get and validate target ---
        host = self.target_var.get().strip()
        if not host:
            self._set_status("⚠️  Please enter a target IP address or hostname.", color="orange")
            self.target_entry.focus()
            return

        # --- 2. Build port list from preset or custom range ---
        preset_choice = self.preset_var.get()

        if preset_choice == "Custom Range":
            ports = self._get_custom_port_range()
            if ports is None:
                return  # Validation failed inside _get_custom_port_range()
        else:
            ports = PORT_PRESETS.get(preset_choice, [])

        if not ports:
            self._set_status("⚠️  No ports selected. Choose a preset or set a custom range.", color="orange")
            return

        # --- 3. Reset state for new scan ---
        self.open_port_count = 0
        self.total_ports_to_scan = len(ports)
        self.scan_start_time = datetime.now()
        self._clear_results()

        # --- 4. Print scan header to results box ---
        self._print_scan_header(host, ports, preset_choice)

        # --- 5. Update UI to "scanning" state ---
        self._set_scanning_state(True)
        self._set_status(f"🔍  Scanning {host} — {len(ports)} ports queued...", color="#00d4ff")

        # --- 6. Start the timer updater ---
        self._update_timer()

        # --- 7. Launch the scan via core/scanner.py ---
        self.scanner.start_scan(
            host        = host,
            ports       = ports,
            on_result   = self._on_port_result,     # Called for each open port
            on_complete = self._on_scan_complete,   # Called when scan finishes
            on_error    = self._on_scan_error       # Called if host is invalid
        )

    # -------------------------------------------------------------------------

    def _on_stop_clicked(self):
        """
        Called when the Stop button is clicked.
        Signals the scanner to stop gracefully.
        """
        if self.scanner.is_scanning():
            self.scanner.stop_scan()
            self._set_status("⛔  Stop signal sent — waiting for threads to finish...", color="orange")
            self.stop_btn.configure(state="disabled")

    # -------------------------------------------------------------------------

    def _on_clear_clicked(self):
        """Clears the results textbox and resets counters."""
        self._clear_results()
        self.open_port_count = 0
        self.open_ports_label.configure(text="Open Ports: 0")
        self.time_label.configure(text="Time: --")
        self.progress_bar.set(0)
        self._set_status("Results cleared. Ready for a new scan.", color="#aaaaaa")
        self._insert_welcome_message()

    # -------------------------------------------------------------------------

    def _on_copy_clicked(self):
        """Copies all text in the results box to the system clipboard."""
        content = self.results_textbox.get("1.0", "end")
        self.clipboard_clear()
        self.clipboard_append(content)
        self._set_status("✅  Results copied to clipboard!", color="#00ff88")

    # =========================================================================
    # SCANNER CALLBACKS — called from background threads
    # IMPORTANT: These use self.after() to update UI safely from threads.
    #            Tkinter is NOT thread-safe. Never update widgets directly
    #            from a background thread — always schedule via after().
    # =========================================================================

    def _on_port_result(self, result: dict):
        """
        Called by the scanner for every OPEN port found.
        Runs in a BACKGROUND THREAD — must use self.after() for UI updates.

        Args:
            result (dict): {"port": int, "status": str, "service": str, "error": str}
        """
        # Schedule the UI update on the main thread
        self.after(0, self._display_open_port, result)

    # -------------------------------------------------------------------------

    def _on_scan_complete(self, total_open: int, was_stopped: bool):
        """
        Called by the scanner when the scan finishes (or is stopped).
        Runs in a BACKGROUND THREAD — must use self.after() for UI updates.
        """
        self.after(0, self._handle_scan_complete, total_open, was_stopped)

    # -------------------------------------------------------------------------

    def _on_scan_error(self, error_message: str):
        """
        Called by the scanner if a fatal error occurs (e.g., invalid host).
        Runs in a BACKGROUND THREAD — must use self.after() for UI updates.
        """
        self.after(0, self._handle_scan_error, error_message)

    # =========================================================================
    # UI UPDATE METHODS — run on the MAIN THREAD (scheduled via after())
    # =========================================================================

    def _display_open_port(self, result: dict):
        """Appends one open port result to the results textbox."""
        self.open_port_count += 1
        self.open_ports_label.configure(text=f"Open Ports: {self.open_port_count}")

        port    = result["port"]
        service = result["service"]

        # Format the output row nicely
        line = f"  [OPEN]  Port {port:<6}  │  {service}\n"
        self._append_to_results(line)

    # -------------------------------------------------------------------------

    def _handle_scan_complete(self, total_open: int, was_stopped: bool):
        """Updates UI when the scan is fully finished."""
        self._set_scanning_state(False)

        # Print summary footer
        elapsed = self._get_elapsed_time()
        footer = (
            f"\n{'─'*55}\n"
            f"  {'SCAN STOPPED' if was_stopped else 'SCAN COMPLETE'}\n"
            f"  Open Ports Found : {total_open}\n"
            f"  Time Elapsed     : {elapsed}\n"
            f"{'─'*55}\n"
        )
        self._append_to_results(footer)

        if was_stopped:
            self._set_status(f"⛔  Scan stopped manually. {total_open} open port(s) found.", color="orange")
        else:
            self._set_status(f"✅  Scan complete! {total_open} open port(s) found in {elapsed}.", color="#00ff88")

        self.time_label.configure(text=f"Time: {elapsed}")

    # -------------------------------------------------------------------------

    def _handle_scan_error(self, message: str):
        """Shows a fatal error message and resets the UI."""
        self._set_scanning_state(False)
        self._set_status(f"❌  Error: {message}", color="#ff4444")
        self._append_to_results(f"\n  ❌ ERROR: {message}\n")

    # =========================================================================
    # HELPER METHODS
    # =========================================================================

    def _get_custom_port_range(self):
        """
        Validates and returns the custom port range as a list.
        Returns None if validation fails (and shows an error).
        """
        try:
            start = int(self.start_port_var.get().strip())
            end   = int(self.end_port_var.get().strip())
        except ValueError:
            self._set_status("⚠️  Custom port range must be numbers (e.g., 1 to 1024).", color="orange")
            return None

        if not (1 <= start <= 65535) or not (1 <= end <= 65535):
            self._set_status("⚠️  Ports must be between 1 and 65535.", color="orange")
            return None

        if start > end:
            self._set_status("⚠️  Start port cannot be greater than end port.", color="orange")
            return None

        return list(range(start, end + 1))

    # -------------------------------------------------------------------------

    def _set_scanning_state(self, is_scanning: bool):
        """
        Toggles the UI between "scanning" and "idle" states.
        Enables/disables buttons and starts/stops the progress bar animation.
        """
        if is_scanning:
            self.start_btn.configure(state="disabled")
            self.stop_btn.configure(state="normal")
            self.target_entry.configure(state="disabled")
            self.preset_dropdown.configure(state="disabled")
            self.progress_bar.start()       # Starts the spinning animation
        else:
            self.start_btn.configure(state="normal")
            self.stop_btn.configure(state="disabled")
            self.target_entry.configure(state="normal")
            self.preset_dropdown.configure(state="normal")
            self.progress_bar.stop()
            self.progress_bar.set(0)

    # -------------------------------------------------------------------------

    def _set_status(self, message: str, color: str = "#aaaaaa"):
        """Updates the live status bar message."""
        self.status_var.set(message)
        self.status_label.configure(text_color=color)

    # -------------------------------------------------------------------------

    def _append_to_results(self, text: str):
        """Appends text to the results textbox and auto-scrolls to the bottom."""
        self.results_textbox.configure(state="normal")
        self.results_textbox.insert("end", text)
        self.results_textbox.see("end")           # Auto-scroll to latest result
        self.results_textbox.configure(state="disabled")

    # -------------------------------------------------------------------------

    def _clear_results(self):
        """Clears all text from the results textbox."""
        self.results_textbox.configure(state="normal")
        self.results_textbox.delete("1.0", "end")
        self.results_textbox.configure(state="disabled")

    # -------------------------------------------------------------------------

    def _print_scan_header(self, host: str, ports: list, preset: str):
        """Prints a formatted scan header to the results box."""
        timestamp = datetime.now().strftime("%Y-%m-%d  %H:%M:%S")
        header = (
            f"{'═'*55}\n"
            f"  TCP PORT SCANNER\n"
            f"{'─'*55}\n"
            f"  Target   : {host}\n"
            f"  Preset   : {preset}\n"
            f"  Ports    : {len(ports)} ports queued\n"
            f"  Started  : {timestamp}\n"
            f"{'═'*55}\n\n"
            f"  {'STATUS':<10}  {'PORT':<8}  │  {'SERVICE'}\n"
            f"  {'─'*8}  {'─'*6}  ┼  {'─'*25}\n"
        )
        self._append_to_results(header)

    # -------------------------------------------------------------------------

    def _insert_welcome_message(self):
        """Inserts the initial welcome text into the results area."""
        welcome = (
            "  ╔══════════════════════════════════════════════════╗\n"
            "  ║         TCP PORT SCANNER — READY                 ║\n"
            "  ╠══════════════════════════════════════════════════╣\n"
            "  ║                                                   ║\n"
            "  ║  1. Enter a target IP address or hostname above   ║\n"
            "  ║  2. Choose a port preset from the dropdown        ║\n"
            "  ║  3. Click  ▶ Start Scan                           ║\n"
            "  ║                                                   ║\n"
            "  ║  ⚠  Only scan systems you have permission to     ║\n"
            "  ║     test. Unauthorized scanning is illegal.       ║\n"
            "  ║                                                   ║\n"
            "  ║  Test target: scanme.nmap.org  (safe & legal)     ║\n"
            "  ║                                                   ║\n"
            "  ╚══════════════════════════════════════════════════╝\n"
        )
        self._append_to_results(welcome)

    # -------------------------------------------------------------------------

    def _get_elapsed_time(self) -> str:
        """Returns formatted elapsed time since scan started."""
        if not self.scan_start_time:
            return "--"
        delta = datetime.now() - self.scan_start_time
        seconds = int(delta.total_seconds())
        if seconds < 60:
            return f"{seconds}s"
        return f"{seconds // 60}m {seconds % 60}s"

    # -------------------------------------------------------------------------

    def _update_timer(self):
        """
        Updates the elapsed time label every second while scanning.
        Uses self.after(1000, ...) to schedule itself — no extra threads needed.
        """
        if self.scanner.is_scanning():
            elapsed = self._get_elapsed_time()
            self.time_label.configure(text=f"Time: {elapsed}")
            self.after(1000, self._update_timer)     # Call again after 1 second
