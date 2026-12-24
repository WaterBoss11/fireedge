# FoxEdge Labs privacy notice for the Windows Store preview

December 24, 2026

FoxEdge Labs is a test browser for Windows. Use sample accounts and test data. You do not need a FoxEdge account. The browser has no FoxEdge analytics endpoint, remote access service or cloud account sync.

## Browsing and search

Visiting a site sends it your request, including the address, connection IP, browser information and any cookies that apply. Sites can load content from other providers. Google receives queries you submit in the search box or address bar. Your internet provider and network services may also see connection information. Ordinary tabs use your normal network connection. Opening the Tor Project website does not change that.

## On your PC

The preview uses a separate profile for the current Windows user. Chromium stores site data, including cookies, cache and local storage. Sites set cookie lifetimes. You can clear cookies in Settings. This can sign you out and leaves other site storage in place.

The History page keeps up to 2,000 distinct recent web addresses with times. It drops the query and fragment. It encrypts this list using Electron safeStorage on Windows. Pause recording or clear the list in Settings. Recently closed tabs can retain full URLs in memory until cleared or closed. Clearing the history list does not erase imported history, downloads or website data.

Shortcuts and preferences stay in the app profile. Edit or remove shortcuts from the new tab. The bundled playback extension reads video IDs and playback state on supported YouTube pages. It keeps the position, time and pause state locally. The Resume panel offers a clear option and prunes entries older than 30 days or beyond the latest 100 when it refreshes. Downloaded files remain in the location you choose until you delete them.

## Optional imports

When you choose export files, a local helper reads website addresses, names, usernames, passwords, notes, bookmarks or history as applicable. It checks for duplicate entries and shows counts before saving. The app does not upload the exports or import active session cookies. The saved library uses Windows Data Protection for the current account. Someone using the unlocked account can view saved items. Use Saved items to review or remove individual entries. Copying a password puts it on the Windows clipboard, which other apps may read. The app attempts to clear the copy after 20 seconds.

Original export files stay where you put them. Password CSV files are readable as ordinary text. Delete them and any copies in the Recycle Bin after checking your import.

## Distribution and support

Microsoft manages Store accounts, invitations, installation and distribution under its own privacy terms. The browser does not send the publisher a list of sites, passwords or cookie values. To report a problem, use [the project issue tracker](https://github.com/WaterBoss11/fireedge/issues). Reports there are public. Never include passwords, account identifiers, browsing records, screenshots of private pages or export files.
