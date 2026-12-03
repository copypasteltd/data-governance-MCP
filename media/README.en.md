# Actual UI and demonstration media

[中文](<README.md>) · [Project](<../README.en.md>) · [Capture manifest](<capture-manifest.json>) · [GIF manifest](<gif-manifest.json>)

Real source builds ran in temporary isolated Chromium profiles against a separate seeded synthetic enterprise/database. APP, tenant governance and platform sessions used ordinary UI logins. Passwords, cookies and OAuth tokens were excluded from recordings. The extension is an actual unpacked Chrome MV3 development build in an unauthenticated state; OAuth/capture/upload/store acceptance is not claimed.

During real page operations, viewport JPEGs were sampled at up to2fps and encoded in order as silent WebM/GIF. Timing is illustrative, not performance evidence. This is not the native Playwright video stream.

|Surface|Screenshot|GIF|WebM|
|---|---|---|---|
|APP|[Library](<screenshots/app-library.png>)|[Walkthrough](<gifs/app-walkthrough.gif>)|[Video](<videos/app-walkthrough.webm>)|
|Tenant admin|[Spaces](<screenshots/admin-spaces.png>)|[Walkthrough](<gifs/admin-walkthrough.gif>)|[Video](<videos/admin-walkthrough.webm>)|
|Platform admin|[Tenants](<screenshots/admin-platform-tenants.png>)|[Walkthrough](<gifs/platform-walkthrough.gif>)|[Video](<videos/platform-walkthrough.webm>)|
|MV3 extension|[Side panel](<screenshots/extension-sidepanel.png>)|[Walkthrough](<gifs/extension-walkthrough.gif>)|[Video](<videos/extension-walkthrough.webm>)|

Media documents the interface only. It does not repair the31unpassed targeted regressions or certify full business/security/cloud acceptance. See [validation](<../docs/validation/README.en.md>). GIF encoding may combine identical adjacent frames; total duration was checked against500ms per captured source frame.
