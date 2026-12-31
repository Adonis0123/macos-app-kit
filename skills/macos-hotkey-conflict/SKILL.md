---
name: macos-hotkey-conflict
description: "Add or repair the warning a macOS app shows when macOS or another app already uses its global shortcut. Manual only."
license: MIT
metadata:
  author: Adonis0123
  version: "0.1.0"
disable-model-invocation: true
---

# macOS Hotkey Conflict

Give the app in the current repository a truthful shortcut conflict warning, or repair one that never appears. Claims cite `F-xx` entries in the kit's `docs/facts.md`. `<skill-dir>` is this skill's directory.

An ordinary `RegisterEventHotKey` call succeeds even when another app holds the key exclusively, and then stays silent (`F-24`). A warning that relies only on that status practically never shows.

## 1. Find how the app listens

Search the repository for `RegisterEventHotKey`, `tapCreate`, `addGlobalMonitorForEvents`, `KeyboardShortcuts`, `MASShortcut`, `global-hotkey` and `hs.hotkey`.

| The app uses | What a conflict means | Before probing |
| --- | --- | --- |
| Ordinary Carbon registration | An exclusive owner silences this app | Release this app's own registration |
| Exclusive Carbon registration | `-9878` means another exclusive owner, once a duplicate in this process is ruled out | No probe needed, use the status |
| Event tap that drops the key event | This app wins and the other app's command stops working (`F-26`) | Nothing to release |
| Listen-only tap, a tap that passes the event on, or `addGlobalMonitorForEvents` | Both apps react to the key | Nothing to release |
| A library or Hammerspoon | Read its source for the options it passes | Follow the matching row |

No global shortcut in the repository: say so and stop.

## 2. Add the detection

- **Swift**: copy `<skill-dir>/templates/HotkeyConflict.swift` into the target that registers shortcuts. Adapt names and access levels, keep the logic.
- **Rust, JXA or another language**: port the same two calls. `isHeldExclusively` registers with option `1`, unregisters at once and compares the status with `-9878`. `systemChords` reads `CopySymbolicHotKeys` (`F-25`) and returns `nil` when that call fails, so a failed lookup is not mistaken for an empty list.
- The template holds only what Carbon can register. An event tap app that supports Fn combinations must skip the check for those chords instead of dropping the Fn key.

Rules that are easy to break:

1. Only `-9878` (`eventHotKeyExistsErr`) means the key is taken. Report any other non-zero status as a failed registration, without blaming another app.
2. Release this app's own registration of the chord, probe, then register again. Otherwise the app reports a conflict with itself (`F-24`).
3. Go back to an ordinary registration after the probe. Holding a key exclusively silences other apps.
4. Keep the ordinary registration, or retry it, while another app holds the key, so the shortcut recovers when that app quits.
5. Check at launch, after recording a shortcut and when the settings open. Never on a timer.
6. Never probe while the shortcut is the way out of a running mode, such as a screen lock or a capture.
7. A preview process registers and probes nothing (`F-20`).

## 3. Show the result

| Finding | What to tell the user |
| --- | --- |
| Held exclusively, app uses Carbon | The shortcut does not work. Offer to change it |
| Held exclusively, app's event tap drops the key | The key no longer reaches the other app while this one runs |
| Held exclusively, app only listens or passes the key on | The key triggers both apps |
| Registration failed with another status | The shortcut could not be set up. Offer to change it and log the status |
| Enabled macOS shortcut | macOS uses it too and one of the two may not work |
| Known app is running and its maker documents this default | It may use the key too. Name the app and say "may" |
| Nothing found | Show nothing |

- Warn, do not block. When both apps can coexist and the warning would stay on screen, offer **Ignore** for that owner and key only.
- Never write "no conflict". Ordinary registrations and event taps are invisible (`F-24`, `F-26`), and no public API that lists them was found.
- Keep a list of known apps short and cite the maker's documentation for each default. Leave it out when there is nothing to cite.
- Follow the repository's wording, theme and languages.

## 4. Verify with a second process

A single process cannot show the failure. Build the probe outside the repository:

```bash
swiftc -o "$TMPDIR/hotkey-probe" <skill-dir>/scripts/hotkey-probe.swift
"$TMPDIR/hotkey-probe" hold 106 6912 exclusive 20
```

That holds Control-Option-Shift-Command-F16 for 20 seconds. Point a test build of the app, or a harness around its real detection code, at the same chord. Never use the user's own shortcut.

| Case | Expected |
| --- | --- |
| `hold … exclusive` in the second process | Warning appears |
| `hold … ordinary` in the second process | No warning, by design |
| Only the app itself holds the key | No warning |
| Second process ends, then the app checks again | Warning clears and the shortcut works |
| An enabled macOS shortcut (`hotkey-probe system` lists them) | macOS warning appears |

Look at the warning in light and dark appearance (`macos-app-dev` covers previews). Report a case that did not run as `UNVERIFIED`. Stop helpers by PID.

## Report

Name the listening method, what is detected now and what stays invisible, with the result of each case above. Do not commit, install or release unless the user asks.
