"""Tkinter desktop interface for secure update distribution."""

from __future__ import annotations

import queue
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import gui_tasks


@dataclass
class _ActionResult:
    title: str
    result: object | None
    error: Exception | None
    on_success: Callable[[object], None]


class SecureUpdateApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Secure Software Update Distribution")
        self.root.geometry("940x760")
        self.root.minsize(760, 620)
        self.root.protocol("WM_DELETE_WINDOW", self._close)

        self._busy = False
        self._results: queue.Queue[_ActionResult] = queue.Queue()
        self._action_buttons: list[ttk.Button] = []

        self._build_layout()
        self.root.after(100, self._poll_results)

    def _build_layout(self) -> None:
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=3)
        self.root.rowconfigure(2, weight=2)

        self.notebook = ttk.Notebook(self.root)
        self.notebook.grid(row=0, column=0, sticky="nsew", padx=12, pady=(12, 6))

        self._build_keys_tab()
        self._build_publisher_tab()
        self._build_recipient_tab()

        status_frame = ttk.Frame(self.root, padding=(12, 4))
        status_frame.grid(row=1, column=0, sticky="ew")
        status_frame.columnconfigure(1, weight=1)
        ttk.Label(status_frame, text="Status:").grid(row=0, column=0, sticky="w")
        self.status = tk.StringVar(value="Ready")
        ttk.Label(status_frame, textvariable=self.status).grid(
            row=0, column=1, sticky="w", padx=(6, 0)
        )

        activity_frame = ttk.LabelFrame(self.root, text="Activity", padding=8)
        activity_frame.grid(row=2, column=0, sticky="nsew", padx=12, pady=(4, 12))
        activity_frame.columnconfigure(0, weight=1)
        activity_frame.rowconfigure(0, weight=1)
        self.activity = tk.Text(activity_frame, height=8, wrap="word", state="disabled")
        scrollbar = ttk.Scrollbar(
            activity_frame, orient="vertical", command=self.activity.yview
        )
        self.activity.configure(yscrollcommand=scrollbar.set)
        self.activity.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")

    def _build_keys_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=16)
        tab.columnconfigure(1, weight=1)
        self.notebook.add(tab, text="Keys")

        keygen_frame = ttk.LabelFrame(tab, text="Generate key pairs", padding=12)
        keygen_frame.grid(row=0, column=0, columnspan=3, sticky="ew")
        keygen_frame.columnconfigure(1, weight=1)
        self.keys_directory = tk.StringVar()
        self._add_path_row(
            keygen_frame,
            0,
            "Output directory",
            self.keys_directory,
            self._browse_directory(self.keys_directory, "Choose a new key directory"),
        )
        self.keys_passphrase = tk.StringVar()
        self.keys_confirmation = tk.StringVar()
        self._add_entry_row(
            keygen_frame, 1, "Private-key passphrase", self.keys_passphrase, show="*"
        )
        self._add_entry_row(
            keygen_frame, 2, "Confirm passphrase", self.keys_confirmation, show="*"
        )
        self._add_action_button(
            keygen_frame, 3, "Generate keys", self._generate_keys, column=1
        )

        fingerprint_frame = ttk.LabelFrame(tab, text="Publisher key fingerprint", padding=12)
        fingerprint_frame.grid(
            row=1, column=0, columnspan=3, sticky="ew", pady=(14, 0)
        )
        fingerprint_frame.columnconfigure(1, weight=1)
        self.fingerprint_key_path = tk.StringVar()
        self._add_path_row(
            fingerprint_frame,
            0,
            "Public key",
            self.fingerprint_key_path,
            self._browse_file(
                self.fingerprint_key_path,
                "Select publisher public key",
                [("PEM public keys", "*.pem"), ("All files", "*")],
            ),
        )
        self.fingerprint_value = tk.StringVar()
        ttk.Label(fingerprint_frame, text="SHA-256 fingerprint").grid(
            row=1, column=0, sticky="w", padx=(0, 8), pady=5
        )
        ttk.Entry(
            fingerprint_frame, textvariable=self.fingerprint_value, state="readonly"
        ).grid(row=1, column=1, sticky="ew", pady=5)
        ttk.Button(
            fingerprint_frame, text="Copy", command=self._copy_fingerprint
        ).grid(row=1, column=2, padx=(8, 0), pady=5)
        self._add_action_button(
            fingerprint_frame,
            2,
            "Calculate fingerprint",
            self._calculate_fingerprint,
            column=1,
        )

        ttk.Label(
            tab,
            text=(
                "Recipients must trust the publisher public key independently "
                "of the update bundle."
            ),
            wraplength=800,
        ).grid(row=2, column=0, columnspan=3, sticky="w", pady=(14, 0))

    def _build_publisher_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=16)
        tab.columnconfigure(1, weight=1)
        self.notebook.add(tab, text="Publisher")

        self.publish_input = tk.StringVar()
        self.publish_recipient_key = tk.StringVar()
        self.publish_signing_key = tk.StringVar()
        self.publish_passphrase = tk.StringVar()
        self.publish_output = tk.StringVar()
        self.publish_update_id = tk.StringVar()

        self._add_path_row(
            tab,
            0,
            "Update ZIP",
            self.publish_input,
            self._browse_file(
                self.publish_input,
                "Select update archive",
                [("ZIP archives", "*.zip"), ("All files", "*")],
            ),
        )
        self._add_path_row(
            tab,
            1,
            "Recipient public key",
            self.publish_recipient_key,
            self._browse_file(
                self.publish_recipient_key,
                "Select recipient public key",
                [("PEM public keys", "*.pem"), ("All files", "*")],
            ),
        )
        self._add_path_row(
            tab,
            2,
            "Publisher signing private key",
            self.publish_signing_key,
            self._browse_file(
                self.publish_signing_key,
                "Select publisher signing private key",
                [("PEM private keys", "*.pem"), ("All files", "*")],
            ),
        )
        self._add_entry_row(
            tab, 3, "Private-key passphrase", self.publish_passphrase, show="*"
        )
        self._add_path_row(
            tab,
            4,
            "Output bundle",
            self.publish_output,
            self._browse_save_file(
                self.publish_output, "Save update bundle", "update_bundle.zip"
            ),
        )
        self._add_entry_row(tab, 5, "Update ID (optional)", self.publish_update_id)
        self._add_action_button(
            tab, 6, "Encrypt and publish", self._publish_update, column=1
        )

    def _build_recipient_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=16)
        tab.columnconfigure(1, weight=1)
        self.notebook.add(tab, text="Recipient")

        self.receive_bundle = tk.StringVar()
        self.receive_publisher_key = tk.StringVar()
        self.receive_recipient_key = tk.StringVar()
        self.receive_passphrase = tk.StringVar()
        self.receive_output = tk.StringVar()

        self._add_path_row(
            tab,
            0,
            "Update bundle",
            self.receive_bundle,
            self._browse_file(
                self.receive_bundle,
                "Select update bundle",
                [("ZIP bundles", "*.zip"), ("All files", "*")],
            ),
        )
        self._add_path_row(
            tab,
            1,
            "Trusted publisher public key",
            self.receive_publisher_key,
            self._browse_file(
                self.receive_publisher_key,
                "Select trusted publisher public key",
                [("PEM public keys", "*.pem"), ("All files", "*")],
            ),
        )
        self._add_path_row(
            tab,
            2,
            "Recipient private key",
            self.receive_recipient_key,
            self._browse_file(
                self.receive_recipient_key,
                "Select recipient private key",
                [("PEM private keys", "*.pem"), ("All files", "*")],
            ),
        )
        self._add_entry_row(
            tab, 3, "Private-key passphrase", self.receive_passphrase, show="*"
        )
        self._add_path_row(
            tab,
            4,
            "Staging directory",
            self.receive_output,
            self._browse_directory(self.receive_output, "Choose a staging directory"),
        )
        self._add_action_button(
            tab, 5, "Verify and stage update", self._receive_update, column=1
        )
        ttk.Label(
            tab,
            text="The verified ZIP is staged only. This application does not extract or run it.",
            wraplength=800,
        ).grid(row=6, column=0, columnspan=3, sticky="w", pady=(14, 0))

    def _add_entry_row(
        self,
        parent: ttk.Frame,
        row: int,
        label: str,
        variable: tk.StringVar,
        show: str | None = None,
    ) -> ttk.Entry:
        ttk.Label(parent, text=label).grid(
            row=row, column=0, sticky="w", padx=(0, 8), pady=5
        )
        entry = ttk.Entry(parent, textvariable=variable, show=show)
        entry.grid(row=row, column=1, columnspan=2, sticky="ew", pady=5)
        return entry

    def _add_path_row(
        self,
        parent: ttk.Frame,
        row: int,
        label: str,
        variable: tk.StringVar,
        browse: Callable[[], None],
    ) -> None:
        ttk.Label(parent, text=label).grid(
            row=row, column=0, sticky="w", padx=(0, 8), pady=5
        )
        ttk.Entry(parent, textvariable=variable).grid(
            row=row, column=1, sticky="ew", pady=5
        )
        ttk.Button(parent, text="Browse...", command=browse).grid(
            row=row, column=2, padx=(8, 0), pady=5
        )

    def _add_action_button(
        self,
        parent: ttk.Frame,
        row: int,
        text: str,
        command: Callable[[], None],
        column: int,
    ) -> None:
        button = ttk.Button(parent, text=text, command=command)
        button.grid(row=row, column=column, sticky="w", pady=(8, 4))
        self._action_buttons.append(button)

    @staticmethod
    def _browse_file(
        variable: tk.StringVar, title: str, filetypes: list[tuple[str, str]]
    ) -> Callable[[], None]:
        def browse() -> None:
            selected = filedialog.askopenfilename(title=title, filetypes=filetypes)
            if selected:
                variable.set(selected)

        return browse

    @staticmethod
    def _browse_directory(variable: tk.StringVar, title: str) -> Callable[[], None]:
        def browse() -> None:
            selected = filedialog.askdirectory(title=title, mustexist=False)
            if selected:
                variable.set(selected)

        return browse

    @staticmethod
    def _browse_save_file(
        variable: tk.StringVar, title: str, initialfile: str
    ) -> Callable[[], None]:
        def browse() -> None:
            selected = filedialog.asksaveasfilename(
                title=title,
                initialfile=initialfile,
                defaultextension=".zip",
                filetypes=[("ZIP bundles", "*.zip"), ("All files", "*")],
            )
            if selected:
                variable.set(selected)

        return browse

    @staticmethod
    def _required(value: str, label: str) -> str:
        if not value.strip():
            raise ValueError(f"Select or enter {label}.")
        return value

    def _show_validation_error(self, error: Exception) -> None:
        self.status.set("Input required")
        messagebox.showerror("Missing or invalid input", str(error), parent=self.root)

    def _generate_keys(self) -> None:
        directory = self.keys_directory.get()
        passphrase = self.keys_passphrase.get()
        confirmation = self.keys_confirmation.get()
        self.keys_passphrase.set("")
        self.keys_confirmation.set("")
        try:
            directory = self._required(directory, "an output directory")
        except ValueError as error:
            self._show_validation_error(error)
            return

        self._run_action(
            "Generate keys",
            lambda: gui_tasks.generate_keys(directory, passphrase, confirmation),
            self._keys_generated,
        )

    def _keys_generated(self, result: object) -> None:
        keys = result
        assert isinstance(keys, dict)
        private_paths = [str(paths[0]) for paths in keys.values()]
        public_paths = [str(paths[1]) for paths in keys.values()]
        self._append_activity("Private-key files created with restricted permissions.")
        self._append_activity("Public keys: " + ", ".join(public_paths))
        self._append_activity("Private keys: " + ", ".join(private_paths))
        self.status.set("Key pairs generated")
        messagebox.showinfo(
            "Keys generated",
            "Key pairs were generated. Keep private keys secret and share the "
            "publisher public-key fingerprint through a trusted channel.",
            parent=self.root,
        )

    def _calculate_fingerprint(self) -> None:
        try:
            public_key_path = self._required(
                self.fingerprint_key_path.get(), "a publisher public key"
            )
        except ValueError as error:
            self._show_validation_error(error)
            return
        self._run_action(
            "Calculate publisher fingerprint",
            lambda: gui_tasks.public_key_fingerprint_from_file(public_key_path),
            self._fingerprint_calculated,
        )

    def _fingerprint_calculated(self, result: object) -> None:
        fingerprint = str(result)
        self.fingerprint_value.set(fingerprint)
        self._append_activity(f"Publisher public-key fingerprint: {fingerprint}")
        self.status.set("Fingerprint calculated")

    def _copy_fingerprint(self) -> None:
        fingerprint = self.fingerprint_value.get()
        if not fingerprint:
            self._show_validation_error(ValueError("Calculate a fingerprint first."))
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(fingerprint)
        self.status.set("Fingerprint copied to clipboard")

    def _publish_update(self) -> None:
        values = (
            self.publish_input.get(),
            self.publish_recipient_key.get(),
            self.publish_signing_key.get(),
            self.publish_output.get(),
        )
        passphrase = self.publish_passphrase.get()
        self.publish_passphrase.set("")
        try:
            input_path = self._required(values[0], "an update ZIP file")
            recipient_key = self._required(values[1], "the recipient public key")
            signing_key = self._required(values[2], "the publisher signing private key")
            output_path = self._required(values[3], "an output bundle path")
            output = Path(output_path)
            if output.exists():
                if not output.is_file():
                    raise ValueError("The output bundle path exists and is not a file.")
                if not messagebox.askyesno(
                    "Replace bundle?",
                    f"{output} already exists. Replace it?",
                    parent=self.root,
                ):
                    self.status.set("Publication cancelled")
                    return
        except ValueError as error:
            self._show_validation_error(error)
            return

        update_id = self.publish_update_id.get().strip() or None
        self._run_action(
            "Publish update",
            lambda: gui_tasks.publish_from_files(
                input_path,
                recipient_key,
                signing_key,
                passphrase,
                output_path,
                update_id,
            ),
            self._update_published,
        )

    def _update_published(self, result: object) -> None:
        self._append_activity(f"Update bundle created: {result}")
        self.status.set("Update published")
        messagebox.showinfo(
            "Update published",
            f"Encrypted and signed update bundle created:\n{result}",
            parent=self.root,
        )

    def _receive_update(self) -> None:
        values = (
            self.receive_bundle.get(),
            self.receive_publisher_key.get(),
            self.receive_recipient_key.get(),
            self.receive_output.get(),
        )
        passphrase = self.receive_passphrase.get()
        self.receive_passphrase.set("")
        try:
            bundle_path = self._required(values[0], "an update bundle")
            publisher_key = self._required(values[1], "the trusted publisher public key")
            recipient_key = self._required(values[2], "the recipient private key")
            output_directory = self._required(values[3], "a staging directory")
        except ValueError as error:
            self._show_validation_error(error)
            return

        self._run_action(
            "Verify and stage update",
            lambda: gui_tasks.receive_from_files(
                bundle_path,
                publisher_key,
                recipient_key,
                passphrase,
                output_directory,
            ),
            self._update_received,
        )

    def _update_received(self, result: object) -> None:
        self._append_activity(f"Verified update staged at: {result}")
        self.status.set("Signature verified; update staged")
        messagebox.showinfo(
            "Update verified",
            f"Signature and encrypted payload verified.\nStaged archive:\n{result}\n\n"
            "Inspect it before use. It was not extracted or executed.",
            parent=self.root,
        )

    def _run_action(
        self,
        title: str,
        operation: Callable[[], object],
        on_success: Callable[[object], None],
    ) -> None:
        if self._busy:
            return
        self._busy = True
        self.status.set(f"{title} in progress...")
        self._append_activity(f"{title} started.")
        for button in self._action_buttons:
            button.state(["disabled"])

        def work() -> None:
            try:
                result = operation()
            except Exception as error:
                self._results.put(_ActionResult(title, None, error, on_success))
            else:
                self._results.put(_ActionResult(title, result, None, on_success))

        threading.Thread(target=work, name="secure-update-gui-task", daemon=True).start()

    def _poll_results(self) -> None:
        try:
            action_result = self._results.get_nowait()
        except queue.Empty:
            self.root.after(100, self._poll_results)
            return

        self._busy = False
        for button in self._action_buttons:
            button.state(["!disabled"])

        if action_result.error is not None:
            error = action_result.error
            message = f"{type(error).__name__}: {error}"
            self.status.set(f"{action_result.title} failed")
            self._append_activity(f"{action_result.title} failed: {message}")
            messagebox.showerror(
                f"{action_result.title} failed", message, parent=self.root
            )
        else:
            action_result.on_success(action_result.result)
        self.root.after(100, self._poll_results)

    def _append_activity(self, message: str) -> None:
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.activity.configure(state="normal")
        self.activity.insert("end", f"[{timestamp}] {message}\n")
        self.activity.see("end")
        self.activity.configure(state="disabled")

    def _close(self) -> None:
        if self._busy:
            messagebox.showinfo(
                "Operation in progress",
                "Wait for the current operation to finish before closing.",
                parent=self.root,
            )
            return
        self.root.destroy()


def main() -> None:
    root = tk.Tk()
    SecureUpdateApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
