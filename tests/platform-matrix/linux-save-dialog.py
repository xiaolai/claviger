#!/usr/bin/env python3
"""Drive the GTK package on an isolated AT-SPI session with a disposable vault."""

import argparse
import json
import subprocess
import time
from pathlib import Path
from urllib.parse import urlsplit

import pyatspi


def descendants(widget, depth=0):
    yield widget
    if depth < 22:
        for child in widget:
            if child:
                yield from descendants(child, depth + 1)


def accessible(root, name, role=None):
    return next((widget for widget in descendants(root)
                 if widget.name == name and (role is None or widget.getRoleName() == role)), None)


def wait_for(name, find):
    until = time.monotonic() + 18
    while time.monotonic() < until:
        try:
            result = find()
            if result:
                return result
        except (LookupError, RuntimeError, ValueError):
            pass
        time.sleep(0.15)
    raise RuntimeError(f"Timed out waiting for {name}.")


def edit(widget, value):
    if not widget.queryEditableText().setTextContents(value):
        raise RuntimeError("The GTK entry rejected the input.")


def click(widget):
    if not widget.queryAction().doAction(0):
        raise RuntimeError("The GTK control rejected activation.")


def check_sync(app, trace, password):
    known = "Claviger TOTP fixture"
    wait_for("populated vault", lambda: accessible(app, known))
    click(wait_for("Sync now", lambda: accessible(app, "Sync now")))
    wait_for("sync failure", lambda: accessible(app, "Sync failed. Showing the previous vault."))
    assert accessible(app, known), "A failed sync replaced the current rows."

    click(wait_for("Sync now", lambda: accessible(app, "Sync now")))
    wait_for("sync success", lambda: accessible(app, "Vault synced."))
    assert accessible(app, known) is None, "Rows removed on the server survived sync."

    click(wait_for("Sync now", lambda: accessible(app, "Sync now")))
    wait_for("pending sync", lambda: accessible(app, "Syncing vault…"))
    click(accessible(app, "Lock vault"))
    wait_for("delayed sync response", lambda: "fixture-desktop-sync-delayed" in trace.read_text())
    time.sleep(0.5)
    assert accessible(app, "Sign in")
    assert accessible(app, known) is None
    assert accessible(app, "Sync now") is None

    def unlock(button):
        edit(wait_for("Master password", lambda: accessible(app, "Master password")), password)
        click(wait_for(button, lambda: accessible(app, button)))
        wait_for("unlocked vault", lambda: accessible(app, "Lock vault"))

    unlock("Unlock offline")
    wait_for("offline vault", lambda: accessible(app, "Claviger · Offline vault"))
    assert accessible(app, known) is None, "Offline unlock reopened the pre-sync snapshot."
    assert accessible(app, "Sync now") is None
    click(accessible(app, "Lock vault"))
    unlock("Sign in")
    wait_for("populated vault after sign-in", lambda: accessible(app, known))
    click(wait_for("Sync now", lambda: accessible(app, "Sync now")))
    wait_for("revoked session", lambda: accessible(app, "The vault session ended. Sign in again."))
    assert accessible(app, "Sign in")
    assert accessible(app, known) is None
    print("GTK Sync now preserved the vault on failure, renewed it once, replaced the rows and discarded a response after lock.")
    print("Offline unlock reopened the refreshed snapshot. A changed server security stamp locked the vault.")


def check_lifecycle(app, password):
    label = "Claviger protected fixture"
    window = subprocess.check_output(["xdotool", "search", "--onlyvisible", "--pid",
                                      str(app.get_process_id()), "--name", "^Claviger$"],
                                     text=True, timeout=5).strip()
    views = ("Active items", "Archive", "Trash")
    current_view = 0

    def select_item():
        row = wait_for("protected item", lambda: accessible(app, label)).parent
        if not row.parent.querySelection().selectChild(row.getIndexInParent()):
            raise RuntimeError("Could not select the protected item.")

    def select_view(index, name):
        nonlocal current_view
        subprocess.run(["xdotool", "windowfocus", window], check=True, timeout=5)
        click(wait_for("vault view selector", lambda: accessible(app, views[current_view], "toggle button")))
        wait_for(views[index], lambda: accessible(app, views[index]))
        subprocess.run(["xdotool", "key", "--delay", "150", "Home", *["Down"] * index, "Return"],
                       check=True, timeout=5)
        current_view = index
        select_item()
        wait_for(name, lambda: accessible(app, name))

    def move(action, proof, expected):
        field = wait_for("master password field", lambda: accessible(app, "Master password for protected items"))
        edit(field, proof)
        click(wait_for(action, lambda: accessible(app, action)))
        wait_for(expected, lambda: accessible(app, expected))
        if expected == "Item moved.":
            wait_for("item to leave its previous view", lambda: accessible(app, label) is None)

    select_item()
    move("Archive", "incorrect fixture proof", "Enter the master password to confirm this change.")
    move("Archive", password, "Item moved.")
    select_view(1, "Unarchive")
    move("Move to Trash", password, "Item moved.")
    select_view(2, "Restore")
    move("Restore", password, "Item moved.")
    select_view(1, "Unarchive")
    move("Unarchive", password, "Item moved.")
    select_view(0, "Archive")
    click(wait_for("Lock vault", lambda: accessible(app, "Lock vault")))
    wait_for("sign-in form", lambda: accessible(app, "Sign in"))
    assert accessible(app, label) is None
    print("The packaged GTK product passed protected Archive, Trash, Restore, Unarchive and lock.")



def check_editor(app, password):
    title = "Claviger protected fixture"
    renamed = "Claviger protected GTK edit"
    kinds = ("Rename", "Replace notes", "Clear notes")
    window = subprocess.check_output(["xdotool", "search", "--onlyvisible", "--pid",
                                      str(app.get_process_id()), "--name", "^Claviger$"],
                                     text=True, timeout=5).strip()

    def select_item(label):
        row = wait_for(label, lambda: accessible(app, label)).parent
        if not row.parent.querySelection().selectChild(row.getIndexInParent()):
            raise RuntimeError("Could not select the protected item.")

    def open_editor(label, kind):
        select_item(label)
        panel = wait_for("Edit item", lambda: accessible(app, "Edit item"))
        if not panel.getState().contains(pyatspi.STATE_EXPANDED):
            click(panel)

        def visible_title():
            field = accessible(app, "New title")
            return field if field and field.getState().contains(pyatspi.STATE_SHOWING) else None

        wait_for("expanded editing controls", visible_title)
        if kind:
            def radio(name):
                widget = accessible(app, name, "radio button")
                return widget if widget and widget.getState().contains(pyatspi.STATE_SHOWING) else None

            def point_at(name):
                widget = wait_for(name, lambda: radio(name))
                bounds = widget.queryComponent().getExtents(pyatspi.WINDOW_COORDS)
                if bounds.width <= 0 or bounds.height <= 0:
                    raise RuntimeError("The editor mode has no window bounds.")
                subprocess.run(["xdotool", "windowfocus", window, "mousemove", "--window", window,
                                str(bounds.x + bounds.width // 2), str(bounds.y + bounds.height // 2),
                                "click", "1"], check=True, timeout=5)

            name = kinds[kind]
            point_at(name)
            time.sleep(0.35)
            mode = radio(name)
            if not mode or not mode.getState().contains(pyatspi.STATE_CHECKED):
                point_at(kinds[0])
                original = wait_for("focused Rename mode", lambda: radio(kinds[0]) and
                                    radio(kinds[0]).getState().contains(pyatspi.STATE_FOCUSED))
                assert original
                subprocess.run(["xdotool", "key", "--clearmodifiers", "--delay", "150",
                                *(["Right"] * kind)], check=True, timeout=5)
            wait_for(name + " selected", lambda: radio(name) and
                     radio(name).getState().contains(pyatspi.STATE_CHECKED))

    def submit(proof, expected):
        field = wait_for("proof input", lambda: accessible(app, "Master password for protected items"))
        edit(field, proof)
        click(wait_for("Save change", lambda: accessible(app, "Save change")))
        wait_for(expected, lambda: accessible(app, expected))

    open_editor(title, 0)
    edit(wait_for("New title", lambda: accessible(app, "New title")), renamed)
    submit("incorrect fixture proof", "Enter the master password to confirm this change.")
    submit(password, "Item saved.")
    open_editor(renamed, 1)
    edit(wait_for("Replacement notes", lambda: accessible(app, "Replacement notes")),
         "Claviger GTK protected note\nSecond line.")
    submit(password, "Item saved.")
    select_item(renamed)
    edit(wait_for("proof input", lambda: accessible(app, "Master password for protected items")), password)
    click(wait_for("Reveal values", lambda: accessible(app, "Reveal values")))

    def saved_notes():
        return any("Claviger GTK protected note\nSecond line." in widget.queryText().getText(0, -1)
                   for widget in descendants(app) if widget.getRoleName() == "text")

    wait_for("the saved multiline note", saved_notes)
    open_editor(renamed, 2)
    submit(password, "Item saved.")
    click(wait_for("Lock vault", lambda: accessible(app, "Lock vault")))
    wait_for("sign-in form", lambda: accessible(app, "Sign in"))
    assert accessible(app, renamed) is None
    print("The packaged GTK product passed protected rename, multiline notes, clear notes and lock.")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("configuration", type=Path)
    parser.add_argument("destination", type=Path, nargs="?")
    suite = parser.add_mutually_exclusive_group()
    suite.add_argument("--sync-trace", type=Path)
    suite.add_argument("--lifecycle", action="store_true")
    suite.add_argument("--edit", action="store_true")
    options = parser.parse_args()
    config = json.loads(options.configuration.read_bytes())
    endpoint = urlsplit(config["url"])
    output = options.destination
    if (endpoint.scheme != "https" or not endpoint.port or endpoint.netloc != f"localhost:{endpoint.port}"
            or endpoint.path or endpoint.query or endpoint.fragment
            or not config["primaryEmail"].endswith("@claviger.invalid")):
        parser.error("Use a disposable loopback vault.")
    if sum((output is not None, options.sync_trace is not None, options.lifecycle, options.edit)) != 1:
        parser.error("Choose a Save dialog destination, Sync now trace, lifecycle check or edit check.")
    if output and (not output.is_absolute() or not output.parent.is_dir() or output.exists() or output.is_symlink()):
        parser.error("Use a disposable loopback vault and an available absolute destination.")

    desktop = pyatspi.Registry.getDesktop(0)
    app = wait_for("Claviger", lambda: accessible(desktop, "Claviger", "frame"))
    for label, field in (("HTTPS server", "url"), ("Email", "primaryEmail"), ("Master password", "password")):
        entry = wait_for(label, lambda: accessible(app, label))
        edit(entry, config[field])
    if options.sync_trace:
        subprocess.run(["gnome-keyring-daemon", "--unlock", "--components=secrets"],
                       input=b"synthetic fixture keyring", capture_output=True, check=True, timeout=10)
        checkbox = wait_for("offline cache opt-in", lambda: accessible(app, "Keep an encrypted offline vault"))
        window = subprocess.check_output(["xdotool", "search", "--onlyvisible", "--pid",
                                          str(app.get_process_id()), "--name", "^Claviger$"],
                                         text=True, timeout=5).strip()
        subprocess.run(["xdotool", "windowfocus", window], check=True, timeout=5)
        for _ in range(12):
            if checkbox.getState().contains(pyatspi.STATE_FOCUSED):
                break
            subprocess.run(["xdotool", "key", "Tab"], check=True, timeout=5)
            time.sleep(0.1)
        else:
            raise RuntimeError("Keyboard navigation never focused the offline cache control.")
        subprocess.run(["xdotool", "key", "space"], check=True, timeout=5)
        wait_for("offline cache opted in", lambda: checkbox.getState().contains(pyatspi.STATE_CHECKED))
    click(accessible(app, "Sign in"))
    wait_for("unlocked vault", lambda: accessible(app, "Lock vault"))

    if options.sync_trace:
        check_sync(app, options.sync_trace, config["password"])
        return
    if options.lifecycle:
        check_lifecycle(app, config["password"])
        return
    if options.edit:
        check_editor(app, config["password"])
        return

    item = wait_for("protected item", lambda: accessible(app, "Claviger conditional note contender"))
    row = item.parent
    row.parent.querySelection().selectChild(row.getIndexInParent())
    save = wait_for("Save attachment", lambda: accessible(app, "Save attachment"))
    proof = wait_for("master password field", lambda: accessible(app, "Master password for protected items"))

    def open_picker():
        edit(proof, config["password"])
        click(save)
        return wait_for("GTK Save dialog", lambda: accessible(desktop, "Save attachment", "dialog"))

    dialog = open_picker()
    click(wait_for("Cancel", lambda: accessible(dialog, "Cancel")))
    wait_for("dialog dismissal", lambda: accessible(desktop, "Save attachment", "dialog") is None)
    assert not output.exists()

    dialog = open_picker()
    name = wait_for("Name field", lambda: accessible(dialog, "Name:", "text"))
    edit(name, str(output))
    click(wait_for("Save", lambda: accessible(dialog, "Save")))
    wait_for("saved status", lambda: accessible(app, "Attachment saved."))
    assert output.read_bytes() == b"Claviger synthetic attachment preserved during conditional edit."
    assert output.stat().st_mode & 0o777 == 0o600
    assert not list(output.parent.glob(".claviger-*"))
    print("GTK product Save dialog canceled, accepted the supplied path and exported the exact protected attachment bytes.")


if __name__ == "__main__":
    main()
