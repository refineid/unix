# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""One observation or action on Firefox's accessibility tree, in a fresh process.

  cert-ok     press OK on the certificate prompt; exit 0 when done, 3 when absent
  pin-focus   give the Firefox PKCS#11 password dialog field focus; exit 0 when
              focused, 3 when absent (never matches web-page password inputs)
  pin-ok      press OK on the Firefox PKCS#11 password dialog
  page TITLE  exit 0 when a web document whose title contains TITLE is shown
"""

import sys
import time

import pyatspi

CERT_TITLES = ("Käyttäjän todentamispyyntö", "User Identification Request")
# Localized titles and prompts used by Firefox's native PKCS#11 token password
# modal dialog. Scoping pin-focus / pin-ok to dialogs carrying these markers
# outside any `document web` prevents automated typing into web-page inputs.
PIN_DIALOG_MARKERS = (
    "Password Required",
    "Salasana vaaditaan",
    "Lösenord krävs",
    "Parool on vajalik",
    "Master Password",
    "Primary Password",
    "Basic PIN 1",
    "FINEID",
    "RefineID",
    "PKCS#11",
)
OK_LABELS = ("OK", "Kirjaudu sisään", "Sign in", "Log in")


def firefox():
    for app in pyatspi.Registry.getDesktop(0):
        try:
            if "irefox" in (app.name or ""):
                yield app
        except Exception:
            pass


def walk(node, depth=0, maxdepth=16, skip_web_docs=False):
    if depth > maxdepth:
        return
    if skip_web_docs and role(node) == "document web":
        return
    yield node
    try:
        count = node.childCount
    except Exception:
        return
    for i in range(count):
        try:
            ch = node.getChildAtIndex(i)
        except Exception:
            continue
        if ch is not None:
            yield from walk(ch, depth + 1, maxdepth, skip_web_docs=skip_web_docs)


def role(node):
    try:
        return node.getRoleName()
    except Exception:
        return ""


def name(node):
    try:
        return node.name or ""
    except Exception:
        return ""


def press(button):
    action = button.queryAction()
    for i in range(action.nActions):
        if action.getName(i) in ("press", "click", "activate"):
            action.doAction(i)
            return True
    return False


def first(pred, skip_web_docs=False):
    for app in firefox():
        for node in walk(app, skip_web_docs=skip_web_docs):
            try:
                if pred(node):
                    return node
            except Exception:
                pass
    return None


def dialog_has_pin_marker(dialog):
    if any(marker in name(dialog) for marker in PIN_DIALOG_MARKERS):
        return True
    for child in walk(dialog, maxdepth=8, skip_web_docs=True):
        if role(child) in ("label", "static", "paragraph") and any(
            marker in name(child) for marker in PIN_DIALOG_MARKERS
        ):
            return True
    return False


def find_pkcs11_pin_dialog_and_input():
    for app in firefox():
        for node in walk(app, skip_web_docs=True):
            if role(node) not in ("dialog", "alert"):
                continue
            if not dialog_has_pin_marker(node):
                continue
            pw = next(
                (
                    child
                    for child in walk(node, maxdepth=10, skip_web_docs=True)
                    if role(child) == "password text"
                ),
                None,
            )
            if pw is not None:
                return node, pw
    return None, None


def main():
    cmd = sys.argv[1]
    if cmd == "cert-ok":
        dialog = first(
            lambda n: role(n) == "dialog"
            and any(title in name(n) for title in CERT_TITLES),
            skip_web_docs=True,
        )
        if dialog is None:
            sys.exit(3)
        ok = next(
            (
                n
                for n in walk(dialog, skip_web_docs=True)
                if role(n) in ("button", "push button") and name(n) == "OK"
            ),
            None,
        )
        sys.exit(0 if ok is not None and press(ok) else 4)
    elif cmd == "pin-focus":
        _dialog, pw = find_pkcs11_pin_dialog_and_input()
        if pw is None:
            sys.exit(3)
        pw.queryComponent().grabFocus()
        time.sleep(0.3)
        sys.exit(0 if pw.getState().contains(pyatspi.STATE_FOCUSED) else 4)
    elif cmd == "pin-ok":
        dialog, _pw = find_pkcs11_pin_dialog_and_input()
        if dialog is None:
            sys.exit(3)
        ok = next(
            (
                n
                for n in walk(dialog, skip_web_docs=True)
                if role(n) in ("button", "push button") and name(n) in OK_LABELS
            ),
            None,
        )
        sys.exit(0 if ok is not None and press(ok) else 4)
    elif cmd == "page":
        doc = first(lambda n: role(n) == "document web" and sys.argv[2] in name(n))
        sys.exit(0 if doc is not None else 3)
    else:
        sys.exit(2)


if __name__ == "__main__":
    main()
