# CLT Builds & App Architecture Constraints

These rules govern native macOS apps compiled with SwiftPM + Apple Command Line Tools (CLT) or custom/Rust toolchains outside Xcode.

## 1. Command Line Tools without Xcode (`F-01`)

- **SwiftUI state**: `@State` requires the Swift macro plugin bundled with full Xcode. Use `ViewState` (`SwiftUICore.State`) in targets compiled with CLT alone.
- **Testing**: CLT ships no `XCTest` and no macro plugin for `@Test` suites unless `swift-testing` is compiled from source (`import Testing`). Skip test targets when testing pure style/layout; inspect UI changes via isolated `.preview` renders.
- **SDK floor & deployment target**: Pin `minMacOS` in `.agents/macos-app.json` (and `Info.plist`'s `LSMinimumSystemVersion`) to match any API constraint (e.g., macOS 26 when using `TranslationSession(installedSource:target:)` without SwiftUI).

## 2. Never Run Raw CLI GUI Binaries (`F-07`)

- Executing `.build/debug/<App>` or `.build/release/<App>` (including `swift run`) runs the GUI binary as a child of Terminal/IDE (`ppid != 1`), inheriting the terminal's process coalition and attributing TCC requests to the terminal.
- Always bundle into `.app` inside a `.noindex` staging folder (`F-08`) and launch via Launch Services (`/usr/bin/open -n -g`).

## 3. Runtime Safety Guards (`F-04`, `F-10`)

- **App Translocation / DMG launches (`F-10`)**: When users open a quarantined app from Downloads or directly inside a mounted DMG, macOS runs it from a read-only path or `/private/var/folders/.../AppTranslocation/...`. Check `templates/RuntimeGuards.swift` or `templates/runtime_guards.rs` at launch and defer TCC permission requests, Login Item registration, and Sparkle checks until installed into `/Applications`.
- **Owner-only secret storage (`F-04`)**: Without an Apple Team ID, macOS Keychain binds item ACLs to a single build's code hash and prompts for the user's login password after every self-signed update. Store provider API keys and secrets in `~/Library/Application Support/<App>/secrets.json` inside a `0700` directory with `0600` atomic temp-file writes (`OwnerOnlySecretStore` / `write_owner_only_secret`).

## 4. Multi-Binary Apps

- When an app splits a resident daemon (`Contents/MacOS/<Main>`) from an on-demand helper/UI process (`Contents/Helpers/<Panel>`), build both executables before assembly, scrub build-machine `LC_RPATH` and debug symbols on both, and sign helpers before signing the outer `.app` (`F-06`).
