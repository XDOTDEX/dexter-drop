# ✨ Dexter Drop

Premium expiring upload links on my own server — upload a file, share one link, and the file auto-deletes when the time ends.

🌐 **Live site:** https://dexterbots.eu.cc/drop-admin/
👤 **GitHub profile:** https://github.com/XDOTDEX

## Features

- **Direct upload** — choose a file on the main page, upload, get a share link instantly
- **Personal upload links** — generate a link and share it to any phone; they upload with no login
- **Paste-link fetch** — paste a Google Drive share link or any direct link and the server downloads it, then gives you a share link
- **Original quality** — no compression, no recompression, byte-identical files
- **Fast parallel upload** — 16 MB chunks, 6 parallel workers, live speed + progress inside the bar
- **Resume upload** — if the connection drops, re-select the same file and it continues from where it stopped
- **Optional password** 🔒 — set a personal password at upload; the share link asks for it before the file opens
- **Streaming player** — video/audio/image stream inline with seek, plus a Download button
- **Auto-expiry** — pick 1 hour / 6 hours / 24 hours / 3 days / 7 days; link and file auto-delete when time ends
- **Premium look** — animated background video, theme music on the upload page, glass card, confetti on success
- **Limits by server capacity** — max 4 GB per file, storage reserve keeps the server safe

## How it works

`drop_service.py` is a small Python service hooked into my server. Links are signed tokens carrying their expiry; uploads arrive in chunks and are assembled on the server; a cleanup pass deletes expired files.

## More of my work

- Telegram bots & services: https://t.me/DexterBotsHub
- DexBrowser: https://dexterbots.eu.cc/dex-browser/

## Privacy Policy

🔒 **Full policy:** https://dexterbots.eu.cc/drop/privacy

Dexter Drop is a temporary file-sharing service. Your files are yours — we do not want them, we do not keep them, and we do not look at them. Every link and every file **auto-expires and is deleted** when the chosen time ends. Why would we keep your files on our server? We have no reason to — this site only moves a file from one phone to another, and keeping files longer would only waste storage. No accounts, no sign-up, no personal data collected. Your link is your key: share it only with people you trust, and set a password at upload for extra safety.

## Feedback

💬 **Feedback page:** https://dexterbots.eu.cc/drop/feedback — write feedback, attach a photo from your phone, or paste a video link. Video files cannot be attached.

## Keywords

Dexter Drop is a free temporary file sharing and file upload service with
no login and no sign-up: direct upload, direct download links, expiring
links with auto-delete, resumable chunked upload for large files up to
4 GB, original quality with no compression, optional password protection,
and instant video streaming. Share files anonymously — a simple
WeTransfer alternative you can self-host, written in Python.
