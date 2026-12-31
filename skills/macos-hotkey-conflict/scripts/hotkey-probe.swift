// Second process for checking a shortcut conflict warning. Build it into a temporary directory, never the repository:
//   swiftc -o "$TMPDIR/hotkey-probe" hotkey-probe.swift
// Usage: hotkey-probe hold  <keyCode> <carbonModifiers> <ordinary|exclusive> <seconds>
//        hotkey-probe probe <keyCode> <carbonModifiers>
//        hotkey-probe system
// Carbon modifiers: cmd 256, shift 512, option 2048, control 4096. Add them up.

import AppKit
import Carbon

setvbuf(stdout, nil, _IOLBF, 0)

func usage() -> Never {
    FileHandle.standardError.write(Data("usage: hotkey-probe hold <keyCode> <mods> <ordinary|exclusive> <seconds, up to 60> | probe <keyCode> <mods> | system\n".utf8))
    exit(64)
}

func register(_ key: UInt32, _ modifiers: UInt32, exclusive: Bool) -> (status: OSStatus, reference: EventHotKeyRef?) {
    var reference: EventHotKeyRef?
    let status = RegisterEventHotKey(key, modifiers, EventHotKeyID(signature: 0x5052_4F42, id: 1), GetApplicationEventTarget(),
                                     exclusive ? OptionBits(kEventHotKeyExclusive) : 0, &reference)
    return (status, reference)
}

let arguments = Array(CommandLine.arguments.dropFirst())
let app = NSApplication.shared
app.setActivationPolicy(.accessory)

switch arguments.first {
case "hold":
    guard arguments.count == 5, let key = UInt32(arguments[1]), let modifiers = UInt32(arguments[2]),
          ["ordinary", "exclusive"].contains(arguments[3]), let seconds = Double(arguments[4]), (0.1...60).contains(seconds) else { usage() }
    var pressed = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
    InstallEventHandler(GetApplicationEventTarget(), { _, _, _ in print("pressed"); return noErr }, 1, &pressed, nil, nil)
    let status = register(key, modifiers, exclusive: arguments[3] == "exclusive").status
    print("hold \(arguments[3]) status=\(status) pid=\(getpid())")
    guard status == noErr else { exit(1) }
    DispatchQueue.main.asyncAfter(deadline: .now() + seconds) { exit(0) }
    app.run()
case "probe":
    guard arguments.count == 3, let key = UInt32(arguments[1]), let modifiers = UInt32(arguments[2]) else { usage() }
    let result = register(key, modifiers, exclusive: true)
    if let reference = result.reference { UnregisterEventHotKey(reference) }
    let verdict = switch result.status {
    case noErr: "no exclusive owner (ordinary owners and event taps stay invisible)"
    case OSStatus(eventHotKeyExistsErr): "held exclusively by another app"
    default: "unexpected status"
    }
    print("probe status=\(result.status) \(verdict)")
case "system":
    var list: Unmanaged<CFArray>?
    guard CopySymbolicHotKeys(&list) == noErr, let entries = list?.takeRetainedValue() as? [[String: Any]] else { exit(1) }
    for entry in entries where (entry[kHISymbolicHotKeyEnabled as String] as? Bool) == true {
        print("keyCode=\(entry[kHISymbolicHotKeyCode as String] ?? "?") modifiers=\(entry[kHISymbolicHotKeyModifiers as String] ?? "?")")
    }
default: usage()
}
