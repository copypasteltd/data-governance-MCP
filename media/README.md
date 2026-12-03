# 实际界面与演示媒体 / Actual UI and demonstration media

[English](<README.en.md>) · [项目](<../README.md>) · [截图与视频清单](<capture-manifest.json>) · [GIF清单](<gif-manifest.json>)

所有页面由临时独立Chromium配置运行真实源码构建，使用单独创建、随后删除的合成演示企业/数据库，不连接生产账号。APP、企业治理、平台管理分别正常登录后拍摄；没有录制登录密码、Cookie或OAuth token。插件是真实加载的Chrome MV3开发构建，未授权状态，仅展示连接/隐私/侧栏，不代签OAuth、采集、上传或商店发布。

录屏方法：在真实浏览器页面操作期间以最高2fps采样viewport JPEG，按采样顺序编码为WebM及GIF；时序仅供演示、无声音，不能用作性能/响应时延证据。并非Playwright原生实时video流。

|界面|截图|GIF|WebM|
|---|---|---|---|
|APP|[文件资料](<screenshots/app-library.png>) / [检索](<screenshots/app-search-results.png>)|[演示](<gifs/app-walkthrough.gif>)|[视频](<videos/app-walkthrough.webm>)|
|企业管理|[空间](<screenshots/admin-spaces.png>) / [成员](<screenshots/admin-members.png>)|[演示](<gifs/admin-walkthrough.gif>)|[视频](<videos/admin-walkthrough.webm>)|
|平台admin|[企业](<screenshots/admin-platform-tenants.png>)|[演示](<gifs/platform-walkthrough.gif>)|[视频](<videos/platform-walkthrough.webm>)|
|MV3插件|[侧栏](<screenshots/extension-sidepanel.png>) / [隐私](<screenshots/extension-options.png>)|[演示](<gifs/extension-walkthrough.gif>)|[视频](<videos/extension-walkthrough.webm>)|

媒体只证明界面被执行和采样，不证明31项未通过回归已经修复，也不证明全量业务/安全/云端验收。详细状态见[公开验证](<../docs/validation/README.md>)。GIF编码可能合并相邻相同帧，总时长已按源帧500ms核对。
