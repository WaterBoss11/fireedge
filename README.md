# FoxEdge

I wanted two things from Edge. A black new tab with just my shortcuts and a search box, and a way to get back to the right spot when YouTube reloads at 0:00.

**[Download FoxEdge for Windows](https://github.com/WaterBoss11/fireedge/releases/latest/download/FoxEdge-Setup.exe)** · [Extension ZIP](https://github.com/WaterBoss11/fireedge/releases/latest/download/FoxEdge.zip) · [Checksums](https://github.com/WaterBoss11/fireedge/releases/latest/download/SHA256SUMS.txt) · [Wallpaper](docs/foxedge.png)

![FoxEdge new tab with Google search and four shortcuts on a black background](docs/new-tab.png)

## Windows setup

1. Run **FoxEdge-Setup.exe** and click **Copy path & open Edge**. This puts the new tab and Resume in one folder under `%LOCALAPPDATA%\FoxEdge\Combined` and copies its path.
2. In `edge://extensions`, turn on **Developer mode** and click **Load unpacked**. Paste the path into the Folder box and choose **Select Folder**.
3. Open a new tab. If Edge asks about the change, choose to keep FoxEdge.

The installer is unsigned. If you'd prefer to skip the EXE, extract the **Extension ZIP** somewhere permanent and select its `FoxEdge` folder in step 2. Edge reads the files from there. [Microsoft's guide](https://learn.microsoft.com/en-us/microsoft-edge/extensions-chromium/getting-started/extension-sideloading) shows the controls.

Already using the separate extensions? Keep your existing folders to preserve your settings and playback history. Copy the updated files from [newtab](newtab) or [resume](resume) into their matching folders and click **Reload** on each updated card. Avoid running two copies. To install only one component, grab the [source ZIP](https://github.com/WaterBoss11/fireedge/archive/refs/heads/main.zip) and load just that folder.

### The rest of my setup

I use vertical tabs, keep Downloads on the toolbar and set Google as the address bar search engine. I also use Strict tracking prevention and block third-party cookies, which can break some sites. You can find these options in Edge Settings. Setup leaves your browser preferences alone.

The optional buttons open the Edge Add-ons listings for [uBlock Origin Lite](https://microsoftedge.microsoft.com/addons/detail/ublock-origin-lite/cimighlppcgcoapaliogpjjdehbnofhn) and [SponsorBlock](https://microsoftedge.microsoft.com/addons/detail/sponsorblock-for-youtube-/mbmgnelfcpoecdepckhlhegpcehmpmji). Each has its own permissions.

## New tab

Type a web address to go straight there, or press Enter on a search to send it to Google. Right-click a shortcut to edit or remove it. The sliders in the bottom right let you change the font, switch off the glow, reorder your shortcuts or hide the whole row.

The page loads its font and icons from disk. It makes no requests while you type. Your shortcuts and settings stay in this browser profile.

## Resume

If Edge drops a tab 23 minutes into a video, bring it back and FoxEdge picks up from the last save. A playing video tries to start again when the tab is visible. A paused video stays paused. If Edge blocks autoplay, press Play once.

FoxEdge never opens a missing tab on startup. To bring back the last unfinished video yourself, choose **Extensions → FoxEdge → Resume**. The standalone version is called **FoxEdge Resume**.

- Open a fresh YouTube tab after installing. If you already had a video open, note its time before reloading it once.
- Playback saves about every two seconds, so you might hear the last few words twice.
- A fresh link with a timestamp starts where the link says. Finishing a video clears its saved time.
- Regular YouTube watch pages only. Shorts, live streams and embedded players are skipped.

Resume runs on `www.youtube.com`. It stores the video ID, playback position, pause state and save time locally. Anyone with access to your browser profile could see that history. Cleanup keeps the latest 100 videos and drops entries after 30 days. To erase them sooner, pause playback and choose **Clear progress** in the popup, then confirm.

To uninstall, remove FoxEdge from `edge://extensions` before deleting the extension folder. Removing the extension clears its local data.

## Working on it

Edit the files in [newtab](newtab) or [resume](resume), click **Reload** on the standalone extension card and refresh the page. Neither standalone extension needs a build.

Run the offline tests with Node.js 24 from the repository root.

```sh
node --test tests/newtab.test.cjs tests/resume.test.cjs
```

The tests simulate player events, including a tab disappearing without warning. They don’t touch your YouTube account.

On Windows, run `node installer/build.cjs` to create the combined extension ZIP, setup EXE and checksums in `dist`. The build uses Windows PowerShell and the .NET Framework C# compiler. It checks each extracted file, runs the installer twice in a temporary folder and verifies that it refuses to overwrite a modified copy.

<details>
<summary>Original FoxEdge wallpaper</summary>

[![FoxEdge sunset logo on black](docs/foxedge.png)](docs/foxedge.png)

</details>

[Manrope](newtab/OFL.txt) is bundled under the SIL Open Font License. FoxEdge is an independent project for Microsoft Edge.
