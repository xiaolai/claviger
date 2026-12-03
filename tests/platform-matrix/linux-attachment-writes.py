#!/usr/bin/env python3
"""Drive one attachment recovery phase on a freshly launched GTK process."""

import argparse
import json
from pathlib import Path
from runpy import run_path
import subprocess
import time
from urllib.parse import urlsplit

import pyatspi

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("configuration", type=Path)
    parser.add_argument("phase", choices=("upload", "upload-retry", "remove", "remove-retry"))
    parser.add_argument("source", type=Path)
    args = parser.parse_args()
    config = json.loads(args.configuration.read_text())
    endpoint = urlsplit(config["url"])
    if (endpoint.scheme != "https" or not endpoint.port or endpoint.netloc != f"localhost:{endpoint.port}"
            or endpoint.path or endpoint.query or endpoint.fragment
            or not config["primaryEmail"].endswith("@claviger.invalid")
            or not args.source.is_absolute() or args.source.name != "claviger-mobile-upload-proof.bin"
            or not args.source.is_file()):
        parser.error("Use a disposable loopback vault and the synthetic attachment.")
    helpers = run_path(str(Path(__file__).with_name("linux-save-dialog.py")))
    check(config, args.phase, args.source, helpers)


def check(cfg, mode, source, helpers):
    accessible = helpers["accessible"]
    wait_for = helpers["wait_for"]
    edit = helpers["edit"]
    click = helpers["click"]
    descendants = helpers["descendants"]
    desktop = pyatspi.Registry.getDesktop(0)
    app = wait_for("main window", lambda: accessible(desktop, "Claviger", "frame"))

    def ctl(root, title, role=None):
        def find():
            candidate = accessible(root, title, role)
            if candidate and candidate.getState().contains(pyatspi.STATE_SHOWING):
                return candidate
            return None
        return wait_for(title, find)

    def runkeys(*args):
        subprocess.run(["xdotool", *args], check=True, timeout=6)

    def dialog(text):
        return wait_for(text, lambda: accessible(desktop, text, "dialog"))

    def absent(title):
        wait_for(f"{title} dismissal", lambda: accessible(desktop, title, "dialog") is None)

    for field, key in (("HTTPS server", "url"), ("Email", "primaryEmail"), ("Master password", "password")):
        edit(ctl(app, field), cfg[key])
    click(ctl(app, "Sign in"))
    row = ctl(app, "Claviger protected fixture").parent
    assert row.parent.querySelection().selectChild(row.getIndexInParent())

    def select_file():
        click(ctl(app, "Add attachment"))
        picker = dialog("Add attachment")
        window = subprocess.check_output(["xdotool", "search", "--onlyvisible", "--name", "^Add attachment$"],
                                         text=True, timeout=6).splitlines()[-1]
        runkeys("windowfocus", window)
        runkeys("key", "ctrl+l")

        def focused_entry():
            return next((w for w in descendants(picker) if w.getState().contains(pyatspi.STATE_FOCUSED)
                         and w.getState().contains(pyatspi.STATE_EDITABLE)), None)
        try:
            entry = wait_for("focused picker location entry", focused_entry)
        except RuntimeError:
            print([(w.getRoleName(), w.name) for w in descendants(picker)
                   if w.getState().contains(pyatspi.STATE_SHOWING)], flush=True)
            raise
        edit(entry, str(source))
        runkeys("key", "Return")
        time.sleep(0.45)
        remaining = accessible(desktop, "Add attachment", "dialog")
        if remaining:
            print([(w.getRoleName(), w.name) for w in descendants(remaining)
                   if w.getState().contains(pyatspi.STATE_SHOWING)], flush=True)
            click(ctl(remaining, "Open"))
        absent("Add attachment")
        return dialog("Upload attachment")

    def approve(form, proof):
        entry = wait_for("password entry", lambda: next((w for w in descendants(form)
            if w.name == "Master password" and w.getState().contains(pyatspi.STATE_EDITABLE)), None))
        edit(entry, proof)
        click(ctl(form, "Confirm"))

    if mode == "upload":
        click(ctl(app, "Add attachment"))
        click(ctl(dialog("Add attachment"), "Cancel"))
        absent("Add attachment")
        assert accessible(desktop, "Upload attachment", "dialog") is None
        approve(select_file(), "incorrect fixture proof")
        ctl(app, "The master password was rejected.")
        approve(select_file(), cfg["password"])
        ctl(app, "Attachment change unconfirmed. Retry the saved operation.")
        ctl(app, "Retry attachment change")
    elif mode in ("upload-retry", "remove-retry"):
        click(ctl(app, "Retry attachment change"))
        approve(dialog("Retry attachment change"), cfg["password"])
        ctl(app, "Attachment change confirmed.")
    elif mode == "remove":
        click(ctl(app, "Remove attachment"))
        approve(dialog("Remove attachment"), cfg["password"])
        ctl(app, "Attachment change unconfirmed. Retry the saved operation.")
        ctl(app, "Retry attachment change")
    print(f"GTK installed attachment test passed {mode}.", flush=True)


if __name__ == "__main__":
    main()
