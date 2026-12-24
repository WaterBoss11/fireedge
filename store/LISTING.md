# FoxEdge Labs

Draft for publisher review. For a free Windows desktop test, set **Private audience** on the first submission. Use a known user group containing only the approved tester’s personal Microsoft account. Leave the public availability date unset. Keep all contact details and invitation links in Partner Center.

## Short description

A desktop browser with a customizable new tab, local bookmarks and a way to pick up a YouTube video where you left off.

## Description

FoxEdge Labs is a Windows browser preview built on Chromium. Open a new tab to search Google, type an address or pick a shortcut. Pin the current page with Ctrl+D and right-click a tile to rename it or change where it goes.

Bring over bookmark HTML, a password CSV or a Chrome Takeout history file. Choose the files yourself and review the counts before saving. You can skip import on the first run and come back to it later. Use sample data for testing. The library stays on this PC under the current Windows account. Accounts and signed-in sessions do not sync.

Use Ctrl+H to look up recent visits and Ctrl+Shift+T to reopen a closed site. You can pause history or clear visits and cookies in Settings. For supported YouTube videos, the Resume button shows the last saved position.

This preview uses a separate profile. Site permission requests are denied, which can affect video calls, location services and other features. Normal browsing uses your regular connection. Tor Browser is a separate product and is not included.

## Features

- Custom new-tab shortcuts, fonts and glow
- Optional local import with duplicate checks
- Searchable history with recording controls
- On-device playback positions for supported YouTube videos

## Certification notes

Windows x64 desktop app. No product sign-in or payment required. Launch FoxEdge Labs from Start. Choose Skip for now to open the new tab. Press Ctrl+Shift+I to reopen import, Ctrl+Shift+O for Saved items, Ctrl+H for History and Ctrl+, for Settings. No credentials are needed for review. Test imports with synthetic data only.

The runFullTrust capability is required for the Electron desktop process, sandboxed Chromium child processes and the bundled WinForms import helper. The helper uses native file pickers, Windows Data Protection and an optional clipboard action. The Store build does not include an independent updater or the standalone edition’s optional Tor installer. The app needs no administrator privileges.

## Before submission

Use the reserved name, assigned identity, approved publisher name, accurate market and age-rating answers, a monitored support contact and the reviewed privacy notice. Check current Chromium security support before submitting. Confirm the package and private audience in Partner Center before submitting for certification.
