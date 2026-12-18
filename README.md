# FoxEdge

I wanted two things from Edge. A black new tab with just my shortcuts and a search box, and a way to get back to the right spot when YouTube reloads at 0:00.

I kept them separate so you can use the new tab without giving it access to YouTube.

[Download ZIP](https://github.com/WaterBoss11/fireedge/archive/refs/heads/main.zip) · [Wallpaper](docs/foxedge.png) · [Logo](newtab/edge-256.png)

![FoxEdge new tab with Google search and four shortcuts on a black background](docs/new-tab.png)

## Install in Edge

1. Extract the ZIP somewhere you’ll keep it. Edge reads the files from that folder.
2. Open `edge://extensions` and turn on **Developer mode**.
3. Click **Load unpacked**, open `fireedge-main` and pick **`newtab`** or **`resume`**. To install both, repeat this step for the other folder.

Open a new tab to see FoxEdge. If you already had a video open, note the time before reloading it once. Resume can only start saving after it loads.

## New tab

Type a web address to go straight there, or press Enter on a search to send it to Google. Right-click a shortcut to edit or remove it. The sliders in the bottom right let you change the font, switch off the glow, reorder your shortcuts or hide the whole row.

The page loads its font and icons from disk. It makes no requests while you type. Your shortcuts and settings stay in this browser profile.

## Resume

Say you’re 23 minutes into a video when Edge crashes. Reopen the same video and Resume tries to jump back to the last saved second. If the tab is gone, choose **Extensions → FoxEdge Resume → Resume** to open your most recent unfinished video.

- Playback saves about every two seconds, so you might hear the last few words twice.
- A fresh link with a timestamp starts where the link says. Finishing a video clears its saved time.
- Regular YouTube watch pages only. Shorts, live streams and embedded players are skipped.

Resume runs on `www.youtube.com`. It stores the video ID, playback position and save time locally. Anyone with access to your browser profile could see that history. Cleanup keeps the latest 100 videos and drops entries after 30 days. To erase them sooner, pause playback and choose **Clear progress** in the popup, then confirm.

## Working on it

Edit the files in [newtab](newtab) or [resume](resume), click **Reload** on the extension card and refresh the page. There’s no build step.

Run the offline tests with Node.js 24 from the repository root.

```sh
node --test tests/newtab.test.cjs tests/resume.test.cjs
```

The tests simulate player events, including a tab disappearing without warning. They don’t touch your YouTube account.

<details>
<summary>Original FoxEdge wallpaper</summary>

[![FoxEdge sunset logo on black](docs/foxedge.png)](docs/foxedge.png)

</details>

[Manrope](newtab/OFL.txt) is bundled under the SIL Open Font License. FoxEdge is an independent project for Microsoft Edge.
