// Template: find out whether macOS or another app already uses a global shortcut.
// Copy into the target that registers shortcuts. Citations: F-24, F-25, F-26.

import Carbon

/// A shortcut in Carbon terms: a virtual key code plus `cmdKey`, `shiftKey`, `optionKey` and `controlKey` bits.
/// It cannot express the Fn key. Do not build one from a combination that needs Fn, such as Fn-Q.
public struct HotkeyChord: Hashable, Sendable {
    public let keyCode: UInt32
    public let modifiers: UInt32

    public init(keyCode: UInt32, modifiers: UInt32) {
        self.keyCode = keyCode
        self.modifiers = modifiers & HotkeyConflict.standardModifiers
    }
}

public enum HotkeyConflict {
    static let standardModifiers = UInt32(cmdKey | shiftKey | optionKey | controlKey)

    // WHY: these keys always report the Fn bit. On any other key the bit means the Fn key itself, which a Carbon shortcut cannot hold.
    private static let alwaysFn: Set<Int> = [
        kVK_F1, kVK_F2, kVK_F3, kVK_F4, kVK_F5, kVK_F6, kVK_F7, kVK_F8, kVK_F9, kVK_F10,
        kVK_F11, kVK_F12, kVK_F13, kVK_F14, kVK_F15, kVK_F16, kVK_F17, kVK_F18, kVK_F19, kVK_F20,
        kVK_LeftArrow, kVK_RightArrow, kVK_UpArrow, kVK_DownArrow,
        kVK_Home, kVK_End, kVK_PageUp, kVK_PageDown, kVK_ForwardDelete, kVK_Help,
    ]

    /// The enabled shortcuts from System Settings > Keyboard. Nil when macOS does not answer.
    /// Costs one pass over the list, so never call it on a timer.
    @MainActor public static func systemChords() -> Set<HotkeyChord>? {
        var list: Unmanaged<CFArray>?
        guard CopySymbolicHotKeys(&list) == noErr, let entries = list?.takeRetainedValue() as? [[String: Any]] else { return nil }
        return Set(entries.compactMap { entry in
            guard (entry[kHISymbolicHotKeyEnabled as String] as? Bool) == true,
                  let code = entry[kHISymbolicHotKeyCode as String] as? Int,
                  let modifiers = entry[kHISymbolicHotKeyModifiers as String] as? Int else { return nil }
            return chord(code: code, modifiers: modifiers)
        })
    }

    static func chord(code: Int, modifiers: Int) -> HotkeyChord? {
        guard (0..<0xFFFF).contains(code) else { return nil }
        if modifiers & Int(kEventKeyModifierFnMask) != 0, !alwaysFn.contains(code) { return nil }
        let chord = HotkeyChord(keyCode: UInt32(code), modifiers: UInt32(truncatingIfNeeded: modifiers))
        // WHY: macOS 27 lists a plain F12 that nothing answers to. A plain F12 the user assigned looks the same and is missed too.
        return chord == HotkeyChord(keyCode: UInt32(kVK_F12), modifiers: 0) ? nil : chord
    }

    /// True when another app holds the shortcut exclusively, so an ordinary registration would succeed and stay silent.
    ///
    /// Unregister this process's own registration of the same chord first: a second one in the same process fails with
    /// the same status and looks like a conflict with yourself. False is not proof that the shortcut is free, because
    /// ordinary registrations and event taps are invisible.
    @MainActor public static func isHeldExclusively(_ chord: HotkeyChord) -> Bool {
        var reference: EventHotKeyRef?
        let status = RegisterEventHotKey(chord.keyCode, chord.modifiers, EventHotKeyID(signature: 0x5052_4F42, id: 1),
                                         GetApplicationEventTarget(), OptionBits(kEventHotKeyExclusive), &reference)
        if let reference { UnregisterEventHotKey(reference) }
        return status == OSStatus(eventHotKeyExistsErr)
    }
}
