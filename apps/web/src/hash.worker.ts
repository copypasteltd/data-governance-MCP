import { hashBlob } from "./hash";
self.onmessage = async (event: MessageEvent<{ file: File }>) => {
  try {
    const sha256 = await hashBlob(event.data.file, (progress) =>
      self.postMessage({ progress }),
    );
    self.postMessage({ sha256 });
  } catch {
    self.postMessage({ error: "无法计算文件 hash，请重新选择原文件。" });
  }
};
