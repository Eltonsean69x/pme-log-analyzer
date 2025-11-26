"""
gui.py - Tkinter GUI for PME Log Analyzer / Comm Troubleshooter.

Step 5+6+7+8+9:
- File selection area (Browse + list of selected files)
- Filters (time range, device, driver, error type)
- Main action buttons
- Results area (Treeview for log entries)
- Summary area (errors per device and per error type)
- CSV export for:
    - Filtered log entries
    - Summary
- Status bar at the bottom

Implemented:
- "Parse Logs" calls core.parse_logs(...)
- "Apply Filters" uses core.filter_entries(...)
- "Clear Filters" resets filters and shows all parsed entries again
- Summary uses core.summarize_entries(...) on current entries
- "Export Filtered to CSV" and "Export Summary to CSV" write CSV files
"""

import tkinter as tk
from tkinter import ttk, filedialog
from datetime import datetime
import csv
import os

import core


class PMELogAnalyzerApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("PME Log Analyzer")
        self.geometry("1000x600")

        # Internal state
        self.selected_files = []
        self.all_entries = []       # All parsed LogEntry objects
        self.filtered_entries = []  # Current filtered view

        self._create_widgets()

    def _create_widgets(self) -> None:
        # Root layout: top frame for everything above the status bar
        root_frame = ttk.Frame(self, padding=10)
        root_frame.pack(fill="both", expand=True)

        # --- File selection section ---
        file_frame = ttk.LabelFrame(root_frame, text="Log Files")
        file_frame.grid(row=0, column=0, columnspan=2, sticky="nsew", padx=0, pady=(0, 10))

        # Browse button
        browse_button = ttk.Button(file_frame, text="Browse...", command=self._on_browse_files)
        browse_button.grid(row=0, column=0, padx=(5, 5), pady=5, sticky="w")

        # Info label
        file_info_label = ttk.Label(file_frame, text="Select one or more PME log files (e.g., ION_SystemLog.log).")
        file_info_label.grid(row=0, column=1, padx=(5, 5), pady=5, sticky="w")

        # Listbox for selected files
        self.files_listbox = tk.Listbox(file_frame, height=4)
        self.files_listbox.grid(row=1, column=0, columnspan=2, padx=5, pady=(0, 5), sticky="nsew")

        file_frame.columnconfigure(1, weight=1)
        file_frame.rowconfigure(1, weight=1)

        # --- Filters section ---
        filters_frame = ttk.LabelFrame(root_frame, text="Filters")
        filters_frame.grid(row=1, column=0, sticky="nsew", padx=(0, 10), pady=(0, 10))

        # Date/time from
        ttk.Label(filters_frame, text="From (date/time):").grid(row=0, column=0, sticky="w", padx=5, pady=(5, 2))
        self.from_entry = ttk.Entry(filters_frame, width=25)
        self.from_entry.grid(row=0, column=1, sticky="w", padx=5, pady=(5, 2))

        # Date/time to
        ttk.Label(filters_frame, text="To (date/time):").grid(row=1, column=0, sticky="w", padx=5, pady=2)
        self.to_entry = ttk.Entry(filters_frame, width=25)
        self.to_entry.grid(row=1, column=1, sticky="w", padx=5, pady=2)

        # Device filter (contains text)
        ttk.Label(filters_frame, text="Device (contains):").grid(row=2, column=0, sticky="w", padx=5, pady=2)
        self.device_entry = ttk.Entry(filters_frame, width=25)
        self.device_entry.grid(row=2, column=1, sticky="w", padx=5, pady=2)

        # Driver filter
        ttk.Label(filters_frame, text="Driver (contains):").grid(row=3, column=0, sticky="w", padx=5, pady=2)
        self.driver_entry = ttk.Entry(filters_frame, width=25)
        self.driver_entry.grid(row=3, column=1, sticky="w", padx=5, pady=2)

        # Error type filter
        ttk.Label(filters_frame, text="Error type:").grid(row=4, column=0, sticky="w", padx=5, pady=(2, 5))
        self.error_type_var = tk.StringVar(value="All")
        self.error_type_combo = ttk.Combobox(
            filters_frame,
            textvariable=self.error_type_var,
            state="readonly",
            values=["All", "Timeout", "Modbus Error", "Offline", "Online", "Other"],
            width=22,
        )
        self.error_type_combo.grid(row=4, column=1, sticky="w", padx=5, pady=(2, 5))

        filters_frame.columnconfigure(1, weight=1)

        # --- Buttons section ---
        buttons_frame = ttk.LabelFrame(root_frame, text="Actions")
        buttons_frame.grid(row=1, column=1, sticky="new", padx=0, pady=(0, 10))

        parse_button = ttk.Button(buttons_frame, text="Parse Logs", command=self._on_parse_logs)
        parse_button.grid(row=0, column=0, sticky="ew", padx=5, pady=(5, 2))

        filter_button = ttk.Button(buttons_frame, text="Apply Filters", command=self._on_apply_filters)
        filter_button.grid(row=1, column=0, sticky="ew", padx=5, pady=2)

        clear_filters_button = ttk.Button(buttons_frame, text="Clear Filters", command=self._on_clear_filters)
        clear_filters_button.grid(row=2, column=0, sticky="ew", padx=5, pady=2)

        export_filtered_button = ttk.Button(
            buttons_frame,
            text="Export Filtered to CSV",
            command=self._on_export_filtered,
        )
        export_filtered_button.grid(row=3, column=0, sticky="ew", padx=5, pady=2)

        export_summary_button = ttk.Button(
            buttons_frame,
            text="Export Summary to CSV",
            command=self._on_export_summary,
        )
        export_summary_button.grid(row=4, column=0, sticky="ew", padx=5, pady=(2, 5))

        buttons_frame.columnconfigure(0, weight=1)

        # --- Results section ---
        results_frame = ttk.LabelFrame(root_frame, text="Log Entries")
        results_frame.grid(row=2, column=0, columnspan=2, sticky="nsew", padx=0, pady=(0, 10))

        columns = ("timestamp", "source", "level", "message")
        self.results_tree = ttk.Treeview(results_frame, columns=columns, show="headings")

        self.results_tree.heading("timestamp", text="Timestamp")
        self.results_tree.heading("source", text="Device/Source")
        self.results_tree.heading("level", text="Type/Level")
        self.results_tree.heading("message", text="Message")

        self.results_tree.column("timestamp", width=150, anchor="w")
        self.results_tree.column("source", width=150, anchor="w")
        self.results_tree.column("level", width=100, anchor="w")
        self.results_tree.column("message", width=500, anchor="w")

        # Scrollbar for results
        results_scrollbar = ttk.Scrollbar(
            results_frame,
            orient="vertical",
            command=self.results_tree.yview,
        )
        self.results_tree.configure(yscrollcommand=results_scrollbar.set)

        self.results_tree.grid(row=0, column=0, sticky="nsew")
        results_scrollbar.grid(row=0, column=1, sticky="ns")

        results_frame.columnconfigure(0, weight=1)
        results_frame.rowconfigure(0, weight=1)

        # --- Summary section ---
        summary_frame = ttk.LabelFrame(root_frame, text="Summary")
        summary_frame.grid(row=3, column=0, columnspan=2, sticky="nsew", padx=0, pady=(0, 0))

        summary_columns = ("category", "count")
        self.summary_tree = ttk.Treeview(summary_frame, columns=summary_columns, show="headings", height=6)
        self.summary_tree.heading("category", text="Category")
        self.summary_tree.heading("count", text="Count")

        self.summary_tree.column("category", width=300, anchor="w")
        self.summary_tree.column("count", width=80, anchor="e")

        self.summary_tree.grid(row=0, column=0, sticky="nsew")
        summary_frame.columnconfigure(0, weight=1)
        summary_frame.rowconfigure(0, weight=1)

        # --- Status bar ---
        self.status_var = tk.StringVar(
            value="PME Log Analyzer - ready (parsing, filtering, summary, CSV export, clear filters)"
        )
        status_bar = ttk.Label(
            self,
            textvariable=self.status_var,
            relief="sunken",
            anchor="w",
            padding=(5, 2),
        )
        status_bar.pack(side="bottom", fill="x")

        # Make the main grid resizable
        root_frame.columnconfigure(0, weight=3)
        root_frame.columnconfigure(1, weight=1)
        root_frame.rowconfigure(2, weight=3)
        root_frame.rowconfigure(3, weight=1)

    # --- Helper methods for populating views ---

    def _clear_results_table(self) -> None:
        """Remove all rows from the log entries Treeview."""
        for item in self.results_tree.get_children():
            self.results_tree.delete(item)

    def _populate_results_table(self, entries) -> None:
        """
        Fill the log entries Treeview with LogEntry objects.
        """
        self._clear_results_table()
        for entry in entries:
            self.results_tree.insert(
                "",
                "end",
                values=(
                    entry.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                    entry.source,
                    entry.level,
                    entry.message,
                ),
            )

    def _clear_summary_table(self) -> None:
        """Remove all rows from the summary Treeview."""
        for item in self.summary_tree.get_children():
            self.summary_tree.delete(item)

    def _populate_summary(self, entries) -> None:
        """
        Populate the summary table with errors per device and per error type.
        """
        self._clear_summary_table()

        if not entries:
            return

        summary = core.summarize_entries(entries)
        errors_by_device = summary.get("errors_by_device", {})
        errors_by_type = summary.get("errors_by_type", {})

        # Errors per device
        self.summary_tree.insert("", "end", values=("Errors per device", ""),)
        if errors_by_device:
            for device, count in sorted(errors_by_device.items(), key=lambda x: (-x[1], x[0])):
                label = f"  {device}"
                self.summary_tree.insert("", "end", values=(label, count))
        else:
            self.summary_tree.insert("", "end", values=("  (no error entries)", 0))

        # Blank separator
        self.summary_tree.insert("", "end", values=("", ""))

        # Errors per error type
        self.summary_tree.insert("", "end", values=("Errors per type", ""),)
        if errors_by_type:
            for etype, count in sorted(errors_by_type.items(), key=lambda x: (-x[1], x[0])):
                label = f"  {etype}"
                self.summary_tree.insert("", "end", values=(label, count))
        else:
            self.summary_tree.insert("", "end", values=("  (no error entries)", 0))

    # --- Date/time parsing for filters ---

    def _parse_filter_datetime(self, text: str):
        """
        Parse user-entered filter datetime.

        Accepted formats:
            YYYY-MM-DD
            YYYY-MM-DD HH:MM
            YYYY-MM-DD HH:MM:SS

        Returns:
            datetime object, or None if text is empty.

        Raises:
            ValueError if the format is invalid.
        """
        text = text.strip()
        if not text:
            return None

        formats = [
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M",
            "%Y-%m-%d",
        ]

        for fmt in formats:
            try:
                return datetime.strptime(text, fmt)
            except ValueError:
                continue

        raise ValueError("Invalid datetime format")

    # --- Callbacks ---

    def _on_browse_files(self) -> None:
        paths = filedialog.askopenfilenames(
            title="Select PME log files",
            filetypes=[
                ("Log files", "*.log *.txt"),
                ("All files", "*.*"),
            ],
        )
        if not paths:
            return

        self.selected_files = list(paths)
        self.files_listbox.delete(0, tk.END)
        for p in self.selected_files:
            self.files_listbox.insert(tk.END, p)

        self.status_var.set(f"Selected {len(self.selected_files)} file(s).")

    def _on_parse_logs(self) -> None:
        """
        Parse selected log files using core.parse_logs and display
        results in the main table.
        """
        if not self.selected_files:
            self.status_var.set("No log files selected. Please click 'Browse...' and choose one or more files.")
            return

        self.status_var.set("Parsing logs...")
        self.update_idletasks()

        try:
            entries = core.parse_logs(self.selected_files)
        except Exception as exc:
            # In case core.parse_logs throws unexpectedly.
            self.status_var.set(f"Error while parsing logs: {exc}")
            return

        self.all_entries = entries
        self.filtered_entries = entries

        self._populate_results_table(entries)
        self._populate_summary(entries)

        self.status_var.set(
            f"Parsed {len(entries)} entries from {len(self.selected_files)} file(s)."
        )

    def _on_apply_filters(self) -> None:
        """
        Apply filters using core.filter_entries to the parsed entries.
        """
        if not self.all_entries:
            self.status_var.set("No entries loaded. Parse logs first.")
            return

        # Parse date/time filters
        try:
            start = self._parse_filter_datetime(self.from_entry.get())
        except ValueError:
            self.status_var.set("Invalid 'From' date/time. Use YYYY-MM-DD or YYYY-MM-DD HH:MM[:SS].")
            return

        try:
            end = self._parse_filter_datetime(self.to_entry.get())
        except ValueError:
            self.status_var.set("Invalid 'To' date/time. Use YYYY-MM-DD or YYYY-MM-DD HH:MM[:SS].")
            return

        device_text = self.device_entry.get().strip() or None
        driver_text = self.driver_entry.get().strip() or None
        error_type = self.error_type_var.get()

        # Delegate actual filtering to core
        filtered = core.filter_entries(
            self.all_entries,
            start=start,
            end=end,
            device_contains=device_text,
            driver_contains=driver_text,
            error_type=error_type,
        )

        self.filtered_entries = filtered
        self._populate_results_table(filtered)
        self._populate_summary(filtered)

        self.status_var.set(
            f"Filter applied: {len(filtered)} of {len(self.all_entries)} entries match."
        )

    def _on_clear_filters(self) -> None:
        """
        Clear all filter fields and show all parsed entries again.
        """
        if not self.all_entries:
            self.status_var.set("No entries loaded to reset. Parse logs first.")
            return

        # Reset filter inputs
        self.from_entry.delete(0, tk.END)
        self.to_entry.delete(0, tk.END)
        self.device_entry.delete(0, tk.END)
        self.driver_entry.delete(0, tk.END)
        self.error_type_var.set("All")

        # Restore full dataset
        self.filtered_entries = self.all_entries
        self._populate_results_table(self.all_entries)
        self._populate_summary(self.all_entries)

        self.status_var.set(f"Filters cleared. Showing all {len(self.all_entries)} entries.")

    def _on_export_filtered(self) -> None:
        """
        Export the currently filtered entries (or all entries if no filter
        has been applied) to a CSV file.
        """
        # Decide which list to export
        if self.filtered_entries:
            entries_to_export = self.filtered_entries
        else:
            entries_to_export = self.all_entries

        if not entries_to_export:
            self.status_var.set("No entries to export. Parse logs (and optionally apply filters) first.")
            return

        # Ask for target filename
        filepath = filedialog.asksaveasfilename(
            title="Export Filtered Entries to CSV",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            initialfile="pme_filtered_entries.csv",
        )
        if not filepath:
            self.status_var.set("Export cancelled.")
            return

        try:
            with open(filepath, "w", newline="", encoding="utf-8") as csvfile:
                writer = csv.writer(csvfile)
                # Header row
                writer.writerow(["Timestamp", "Source", "Level", "ErrorType", "Message"])
                # Data rows
                for entry in entries_to_export:
                    writer.writerow([
                        entry.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                        entry.source,
                        entry.level,
                        entry.error_type or "",
                        entry.message,
                    ])
        except Exception as exc:
            self.status_var.set(f"Failed to export filtered entries: {exc}")
            return

        filename = os.path.basename(filepath)
        self.status_var.set(f"Exported filtered entries to {filename}.")

    def _on_export_summary(self) -> None:
        """
        Export the summary (errors per device and per type) to a CSV file,
        based on the current filtered entries (if any) or all entries.
        """
        # Decide which list to base the summary on
        if self.filtered_entries:
            entries_for_summary = self.filtered_entries
        else:
            entries_for_summary = self.all_entries

        if not entries_for_summary:
            self.status_var.set("No entries available to summarize. Parse logs first.")
            return

        summary = core.summarize_entries(entries_for_summary)
        errors_by_device = summary.get("errors_by_device", {})
        errors_by_type = summary.get("errors_by_type", {})

        filepath = filedialog.asksaveasfilename(
            title="Export Summary to CSV",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            initialfile="pme_summary.csv",
        )
        if not filepath:
            self.status_var.set("Export cancelled.")
            return

        try:
            with open(filepath, "w", newline="", encoding="utf-8") as csvfile:
                writer = csv.writer(csvfile)

                # Section: errors per device
                writer.writerow(["Section", "Key", "Count"])
                writer.writerow(["Errors per device", "", ""])
                if errors_by_device:
                    for device, count in sorted(errors_by_device.items(), key=lambda x: (-x[1], x[0])):
                        writer.writerow(["Device", device, count])
                else:
                    writer.writerow(["Device", "(no error entries)", 0])

                # Blank line separator
                writer.writerow([])

                # Section: errors per type
                writer.writerow(["Errors per type", "", ""])
                if errors_by_type:
                    for etype, count in sorted(errors_by_type.items(), key=lambda x: (-x[1], x[0])):
                        writer.writerow(["ErrorType", etype, count])
                else:
                    writer.writerow(["ErrorType", "(no error entries)", 0])

        except Exception as exc:
            self.status_var.set(f"Failed to export summary: {exc}")
            return

        filename = os.path.basename(filepath)
        self.status_var.set(f"Exported summary to {filename}.")


if __name__ == "__main__":
    app = PMELogAnalyzerApp()
    app.mainloop()
