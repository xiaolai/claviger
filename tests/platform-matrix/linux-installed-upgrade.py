#!/usr/bin/env python3
"""Exercise exact Linux packages using the native GTK UI on a private Xvfb session."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.parse import urlsplit

import pyatspi


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_package(path, version):
    prefix = f"Claviger-{version}-linux-arm64"
    with tarfile.open(path, "r:gz") as archive:
        binary = archive.extractfile(f"{prefix}/bin/claviger").read()
        manifest = json.load(archive.extractfile(f"{prefix}/artifact.json"))
        if "dependencyNotices" in manifest:
            notices = manifest.pop("dependencyNotices")
            require(notices.get("file") == "dependency-notices.zip", "Unexpected dependency notice member")
            notice_contents = archive.extractfile(f"{prefix}/dependency-notices.zip").read()
            require(digest(notice_contents) == notices.get("sha256"), "Dependency notice checksum mismatch")
    require(manifest == {
        "name": "Claviger",
        "version": version,
        "target": "linux-arm64",
        "executable": "bin/claviger",
        "sha256": digest(binary),
    }, "Package manifest did not match the executable")
    return binary, {
        "version": version,
        "archiveSHA256": digest(path.read_bytes()),
        "executableSHA256": manifest["sha256"],
    }


def wait_for(operation, description, timeout=25):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if result := operation():
                return result
        except (OSError, RuntimeError, LookupError):
            pass
        time.sleep(0.15)
    raise RuntimeError(f"Timed out waiting for {description}")


def descendants(node):
    yield node
    for child in node:
        yield from descendants(child)


class VaultWindow:
    def __init__(self, pid):
        self.pid = pid
        def find_frame():
            for app in pyatspi.Registry.getDesktop(0):
                if app.get_process_id() == pid:
                    return next((child for child in app if child.name == "Claviger"), None)

        self.frame = wait_for(find_frame, "Claviger window")

    def named(self, label):
        return next((node for node in descendants(self.frame) if node.name == label), None)

    def click(self, label):
        node = wait_for(lambda: next((control for control in descendants(self.frame)
            if control.name == label and control.getRole() in
            (pyatspi.ROLE_PUSH_BUTTON, pyatspi.ROLE_CHECK_BOX)), None), label)
        action = node.queryAction()
        checkbox = node.getRole() == pyatspi.ROLE_CHECK_BOX
        if checkbox:
            window = subprocess.check_output(["xdotool", "search", "--all", "--onlyvisible",
                                              "--pid", str(self.pid), "--name", "^Claviger$"],
                                             text=True, timeout=5).strip()
            subprocess.run(["xdotool", "windowfocus", window], check=True, timeout=5)
            for _ in range(12):
                if node.getState().contains(pyatspi.STATE_FOCUSED):
                    subprocess.run(["xdotool", "key", "space"], check=True, timeout=5)
                    return node
                subprocess.run(["xdotool", "key", "Tab"], check=True, timeout=5)
                time.sleep(0.1)
            raise RuntimeError(f"Tab navigation never focused {label}")
        if action.nActions:
            require(action.doAction(0), f"Could not activate {label}")
        else:
            bounds = node.queryComponent().getExtents(pyatspi.DESKTOP_COORDS)
            require(bounds.width > 0 and bounds.height > 0, f"No onscreen bounds for {label}")
            subprocess.run(["xdotool", "mousemove", str(bounds.x + bounds.width // 2),
                            str(bounds.y + bounds.height // 2), "click", "1"],
                           check=True, timeout=5)
        return node

    def enter_credentials(self, config, *, expect_labels=False):
        fields = [
            node for node in descendants(self.frame)
            if node.getRole() in (pyatspi.ROLE_TEXT, pyatspi.ROLE_ENTRY, pyatspi.ROLE_PASSWORD_TEXT)
            and node.getState().contains(pyatspi.STATE_EDITABLE)
            and node.getState().contains(pyatspi.STATE_SHOWING)
        ]
        require(len(fields) == 4, "Expected four sign-in form controls")
        if expect_labels:
            require([field.name for field in fields] ==
                    ["HTTPS server", "Email", "Master password", "Authenticator code"],
                    "The candidate's sign-in fields lack accessible labels")
        for field, key in zip(fields, ("url", "primaryEmail", "password")):
            require(field.queryEditableText().setTextContents(config[key]),
                    "Could not enter fixture credentials")

    def verify_filters(self, *, item_types, inactive_types):
        vault_list = self.named("Claviger TOTP fixture").parent.parent
        window = subprocess.check_output(["xdotool", "search", "--onlyvisible",
                                          "--pid", str(self.pid), "--name", "^Claviger$"],
                                         text=True, timeout=5).strip()

        def toggle(label):
            return next((node for node in descendants(self.frame)
                         if node.name == label and node.getRole() == pyatspi.ROLE_TOGGLE_BUTTON
                         and node.getState().contains(pyatspi.STATE_SHOWING)), None)

        def rows():
            return {child.name for row in vault_list if row
                    for child in descendants(row) if child.getRole() == pyatspi.ROLE_LABEL}

        def click_center(node):
            bounds = node.queryComponent().getExtents(pyatspi.WINDOW_COORDS)
            require(bounds.width > 0 and bounds.height > 0, f"No onscreen bounds for {node.name}")
            subprocess.run(["xdotool", "mousemove", "--window", window,
                            str(bounds.x + bounds.width // 2), str(bounds.y + bounds.height // 2),
                            "click", "1"], check=True, timeout=5)

        def scope(current, label, count):
            control = wait_for(lambda: toggle(current), current)
            subprocess.run(["xdotool", "windowfocus", window], check=True, timeout=5)
            click_center(control)
            entry = wait_for(lambda: next((node for node in descendants(self.frame)
                if node.name == label and node.getRole() == pyatspi.ROLE_LABEL
                and node.getState().contains(pyatspi.STATE_SHOWING)), None), f"filter option {label}")
            click_center(entry)
            wait_for(lambda: toggle(label), label)
            wait_for(lambda: len(rows()) == count, f"{count} vault rows in {label}")

        scope("All items", "Favorites", 1)
        favorite, = rows()
        require(favorite in ("Claviger exact fill fixture", "Claviger conditional note contender"),
                "The wrong item was displayed in Favorites")
        scope("Favorites", "Claviger folder fixture", 1)
        require(rows() == {favorite}, "The expected item was missing from its folder")
        search = self.named("Search vault").queryEditableText()
        require(search.setTextContents("protected"), "Could not enter the scoped search")
        wait_for(lambda: not rows(), "search results within the folder")
        require(search.setTextContents(""), "Could not clear the scoped search")
        scope("Claviger folder fixture", "No folder", 5)
        require(favorite not in rows(), "The item in the folder appeared in No folder")
        scope("No folder", "All items", 6)

        if item_types:
            scope("All types", "Logins", 3)
            require({favorite, "Claviger protected fixture", "Claviger TOTP fixture"} == rows(),
                    "The login filter returned the wrong rows")
            scope("All items", "Claviger folder fixture", 1)
            scope("Logins", "Cards", 0)
            scope("Claviger folder fixture", "All items", 1)
            require(rows() == {"Claviger card fixture"}, "The card filter returned the wrong row")
            scope("Cards", "Secure notes", 1)
            require(rows() == {"Claviger secure note fixture"}, "The note filter returned the wrong row")
            require(search.setTextContents("protected"), "Could not enter a search in Secure notes")
            wait_for(lambda: not rows(), "search results within Secure notes")
            require(search.setTextContents(""), "Could not clear the type-scoped search")
            scope("Secure notes", "Identities", 1)
            require(rows() == {"Claviger identity fixture"}, "The identity filter returned the wrong row")
            if inactive_types:
                scope("Active items", "Archive", 0)
                scope("Identities", "Cards", 1)
                require(rows() == {"Claviger card fixture"}, "Archive showed the wrong card")
                scope("Archive", "Trash", 0)
                scope("Cards", "Secure notes", 1)
                require(rows() == {"Claviger secure note fixture"}, "Trash showed the wrong note")

    def verify_vault(self, *, offline, writer=False, filters=False, item_types=False, inactive_types=False):
        label = "Claviger · Offline vault" if offline else "Lock vault"
        try:
            wait_for(lambda: self.named(label), label)
        except RuntimeError as error:
            statuses = [node.name for node in descendants(self.frame)
                        if node.getRole() == pyatspi.ROLE_LABEL and node.name]
            raise RuntimeError(f"{error}. Visible labels: {statuses}") from error
        rows = wait_for(lambda: [
            node for node in descendants(self.frame)
            if node.getRole() == pyatspi.ROLE_LIST_ITEM
        ], "vault rows")
        require(len(rows) == 6, "Expected six vault rows")
        names = {child.name for row in rows for child in descendants(row)
                 if child.getRole() == pyatspi.ROLE_LABEL}
        require({"Claviger TOTP fixture", "Claviger protected fixture"} <= names,
                "Expected fixture records were missing")
        require(self.named("The vault opened, but its offline snapshot could not be saved.") is None,
                "GTK reported a snapshot enrollment failure")
        if writer:
            require(offline and self.named("Active items") and not self.named("Sync now"),
                    "The offline writer did not show its vault view selector or exposed online sync")
            item = self.named("Claviger protected fixture").parent
            require(item.parent.querySelection().selectChild(item.getIndexInParent()),
                    "Could not select the offline protected item")
            require(not any(node.name in ("Archive", "Move to Trash")
                            and node.getState().contains(pyatspi.STATE_SHOWING)
                            for node in descendants(self.frame)),
                    "The offline writer exposed a mutation action")
        if filters or item_types or inactive_types:
            self.verify_filters(item_types=item_types or inactive_types, inactive_types=inactive_types)
        self.click("Lock vault")
        wait_for(lambda: self.named("Sign in"), "locked sign-in")
        require(self.named("Claviger TOTP fixture") is None, "A record remained visible after lock")


@contextmanager
def running(*command, **kwargs):
    process = subprocess.Popen(command, **kwargs)
    try:
        yield process
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--baseline-version", default="0.1.0")
    parser.add_argument("--candidate-version", default="0.1.1")
    parser.add_argument("--backend-port", type=int, default=80,
                        help="Disposable Vaultwarden HTTP listener on loopback")
    parser.add_argument("--check-offline-writer", action="store_true")
    parser.add_argument("--check-offline-filters", action="store_true")
    parser.add_argument("--check-offline-item-types", action="store_true")
    parser.add_argument("--check-offline-inactive-item-types", action="store_true",
                        help="Expect a fixture with a card in Archive and a Secure note in Trash")
    args = parser.parse_args()
    if not 1 <= args.backend_port <= 65535:
        parser.error("Use a valid fixture backend port.")
    if not all(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
               for version in (args.baseline_version, args.candidate_version)):
        parser.error("Use versions with three numeric components.")
    original, baseline = read_package(args.baseline, args.baseline_version)
    updated, candidate = read_package(args.candidate, args.candidate_version)
    require(original != updated, "The candidate must replace the installed executable")

    data = json.loads((args.fixture / "config.json").read_text())
    address = urlsplit(data["url"])
    require(address.scheme == "https" and address.port and address.netloc == f"localhost:{address.port}"
            and not address.path and not address.query and not address.fragment
            and data["primaryEmail"].endswith("@claviger.invalid"), "Use a disposable fixture")
    subprocess.run(["gnome-keyring-daemon", "--unlock", "--components=secrets"],
                   input=b"synthetic fixture keyring", capture_output=True, check=True, timeout=10)

    def reachable():
        with socket.create_connection(("127.0.0.1", address.port), timeout=0.5):
            return True

    with tempfile.TemporaryDirectory(prefix="claviger-linux-install-") as temporary:
        root = Path(temporary)
        installed = root / "bin/claviger"
        installed.parent.mkdir()

        def install(binary, receipt):
            next_binary = installed.with_suffix(".stage")
            next_binary.write_bytes(binary)
            next_binary.chmod(0o755)
            next_binary.replace(installed)
            require(digest(installed.read_bytes()) == receipt["executableSHA256"], "Install digest mismatch")

        with (root / "trace.ndjson").open("w+") as trace:
            with running(sys.executable, str(args.fixture / "proxy.py"),
                         "--port", str(address.port), "--backend-port", str(args.backend_port),
                         "--certificate", str(args.fixture / "fixture.crt"),
                         "--key", str(args.fixture / "fixture.key"), stdout=trace):
                wait_for(reachable, "disposable HTTPS gateway")
                install(original, baseline)
                with running(str(installed)) as process:
                    window = VaultWindow(process.pid)
                    window.enter_credentials(data)
                    remember = window.click("Keep an encrypted offline vault")
                    wait_for(lambda: remember.getState().contains(pyatspi.STATE_CHECKED),
                             "offline enrollment checkbox")
                    window.click("Sign in")
                    window.verify_vault(offline=False)
            trace.seek(0)
            requests = [json.loads(line) for line in trace if line.strip()]

        data_root = Path(os.environ["XDG_DATA_HOME"])
        cache, = (data_root / "claviger").glob("*.cache")
        encrypted = cache.read_bytes()
        require(all(value.encode() not in encrypted for value in
                    ("Claviger TOTP fixture", "fixture-protected-password")), "Plaintext in offline cache")
        for binary, receipt in ((updated, candidate), (original, baseline)):
            install(binary, receipt)
            with running(str(installed)) as process:
                window = VaultWindow(process.pid)
                window.enter_credentials(data, expect_labels=receipt is candidate)
                window.click("Unlock offline")
                window.verify_vault(offline=True, writer=receipt is candidate and args.check_offline_writer,
                                    filters=receipt is candidate and args.check_offline_filters,
                                    item_types=receipt is candidate and args.check_offline_item_types,
                                    inactive_types=receipt is candidate and args.check_offline_inactive_item_types)
            require(cache.read_bytes() == encrypted, "The package replacement changed the encrypted snapshot")

    print(json.dumps({
        "baseline": baseline,
        "candidate": candidate,
        "phases": ["online baseline enrollment", "offline upgrade", "offline rollback"],
        "cacheByteIdentical": True,
        "recordsPerPhase": 6,
        "offlineWriterControlsChecked": args.check_offline_writer,
        "offlineFolderAndFavoritesChecked": (args.check_offline_filters or args.check_offline_item_types
                                             or args.check_offline_inactive_item_types),
        "offlineItemTypesChecked": args.check_offline_item_types or args.check_offline_inactive_item_types,
        "offlineInactiveItemTypesChecked": args.check_offline_inactive_item_types,
        "trace": requests,
    }))


if __name__ == "__main__":
    main()
