# Secure Software Update Distribution System — GUI implementation plan

## Goal and scope
Add a desktop interface to the existing Python CLI without changing the bundle format, cryptographic modules, CLI commands or tests. Use Python Tkinter/ttk (standard library; on Ubuntu install `python3-tk` if needed). Keep the CLI available. The GUI is a second interface to the existing workflows, not a new updater.

## Proposed additions
```
src/secure_update/gui.py       # Tk root, tabs, widgets, event handlers
src/secure_update/gui_tasks.py # thin adapters to existing functions, if needed
tests/test_gui_tasks.py        # optional headless adapter tests
GUI_Implementation_Plan.md
```
Run from the repository root:
```bash
source .venv/bin/activate
sudo apt install python3-tk  # only if Tkinter is missing
PYTHONPATH=src python -m secure_update.gui
```
Check availability first with `python -m tkinter`.

## Window layout
Use a `ttk.Notebook` with three tabs: Keys, Publisher, Recipient. Add a shared status line and a read-only activity area. Use file and directory dialogs rather than requiring typed paths. Keep private passphrases masked and out of logs.

### Keys
- Generate keys: select a new output directory, enter and confirm passphrase, call `generate_and_save_keys(directory, password_bytes)`; display resulting paths. Existing key files must not be overwritten.
- Fingerprint: select a public PEM file, call `load_public_key` then `public_key_fingerprint`; display the result with a copy button.
- Clear passphrase fields after use. Explain that publisher verification keys must be trusted independently of the bundle.

### Publisher
Fields: input update ZIP, recipient public PEM, publisher signing private PEM, private-key passphrase, output bundle path, optional update ID. Browse buttons for each path; use a save dialog for the output. On Publish, validate required fields, load keys using `load_public_key` and `load_private_key`, then call `publish_update(input_path, recipient_public_key, signing_private_key, output_path, update_id)`. Display the returned path on success. Confirm before replacing an existing output bundle, since the existing writer can overwrite it.

### Recipient
Fields: bundle ZIP, independently trusted publisher public PEM, recipient private PEM, passphrase, staging directory. On Verify and stage, load keys and call `receive_update(bundle_path, publisher_public_key, recipient_private_key, output_directory)`. Display the returned staged path only on success. Do not extract, install or execute the archive. Existing staged files must not be overwritten.

## Implementation sequence
1. Build the root window, tabs, shared browse helpers and status area. Start with empty forms and no backend calls.
2. Connect Keys actions to existing functions in `keys.py` and `fingerprints.py`.
3. Connect Publisher to `publisher.publish_update` and Recipient to `client.receive_update`. Reuse existing functions, not CLI `main()` (it uses terminal prompts).
4. Add validation, masked passphrase entries, clear errors and success messages. Catch expected file, value, signature, authentication and ZIP errors; never display secrets. Disable action buttons during work. For slow operations use a worker thread and return results to the Tk main thread via `after`/queue; never update widgets from the worker.
5. Test adapters with temporary files and existing test fixtures; manually test valid publication and receipt, wrong passphrase, wrong key, modified bundle, missing paths and existing output. Run `PYTHONPATH=src python -m pytest` to check existing tests.
6. Add GUI launch instructions and screenshots to README/report. Ignore local keys and outputs in Git. Keep the CLI demonstration as a fallback.

## Suggested demonstration
Generate demo keys in a fresh directory, publish a sample ZIP, then verify and stage it using the Recipient tab. Show a rejected modified bundle and the successful staged archive. Explain that the GUI invokes the same underlying workflows as the CLI and that the prototype does not install updates.

## Completion checklist
- GUI launches on Ubuntu with the existing virtual environment.
- All four actions (key generation, fingerprint, publish, receive) work.
- Errors are visible, passphrases are not logged, and no archive is executed.
- Existing CLI and tests remain unchanged and pass.
