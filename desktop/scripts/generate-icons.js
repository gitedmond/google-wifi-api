/* Generate icon.png (512x512), tray-icon.png (32x32), and icon.ico (16..256px) from icon.svg via HTML5 Canvas in Electron. */

const fs = require("fs");
const path = require("path");
const { app, BrowserWindow, nativeImage } = require("electron");

const ASSETS_DIR = path.resolve(__dirname, "..", "assets");
const SVG_PATH = path.join(ASSETS_DIR, "icon.svg");

app.on("window-all-closed", () => {
  // keep app alive until icon generation completes
});

function buildIco(images) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(images.length, 4);

  const dir = Buffer.alloc(16 * images.length);
  let offset = header.length + dir.length;

  images.forEach((img, idx) => {
    const pos = idx * 16;
    const dim = img.size >= 256 ? 0 : img.size;
    dir.writeUInt8(dim, pos + 0);
    dir.writeUInt8(dim, pos + 1);
    dir.writeUInt8(0, pos + 2);
    dir.writeUInt8(0, pos + 3);
    dir.writeUInt16LE(1, pos + 4);
    dir.writeUInt16LE(32, pos + 6);
    dir.writeUInt32LE(img.buf.length, pos + 8);
    dir.writeUInt32LE(offset, pos + 12);
    offset += img.buf.length;
  });

  return Buffer.concat([header, dir, ...images.map((i) => i.buf)]);
}

async function rasterizeSvgViaCanvas(svgText, size) {
  const win = new BrowserWindow({
    width: size,
    height: size,
    show: false,
    webPreferences: { nodeIntegration: false, contextIsolation: true },
  });
  try {
    await win.loadURL("about:blank");
    const svgB64 = Buffer.from(svgText, "utf-8").toString("base64");
    const dataUrl = await win.webContents.executeJavaScript(`
      new Promise((resolve, reject) => {
        const img = new Image();
        img.onload = () => {
          const canvas = document.createElement("canvas");
          canvas.width = ${size};
          canvas.height = ${size};
          const ctx = canvas.getContext("2d");
          ctx.drawImage(img, 0, 0, ${size}, ${size});
          resolve(canvas.toDataURL("image/png"));
        };
        img.onerror = (e) => reject(new Error("SVG failed to load in Image()"));
        img.src = "data:image/svg+xml;base64,${svgB64}";
      });
    `);
    const prefix = "data:image/png;base64,";
    if (!dataUrl || !dataUrl.startsWith(prefix)) {
      throw new Error("Unexpected canvas dataURL output");
    }
    return Buffer.from(dataUrl.slice(prefix.length), "base64");
  } finally {
    win.destroy();
  }
}

app.whenReady().then(async () => {
  try {
    const svgText = fs.readFileSync(SVG_PATH, "utf-8");
    const png512 = await rasterizeSvgViaCanvas(svgText, 512);
    const baseImg = nativeImage.createFromBuffer(png512);
    if (baseImg.isEmpty() || png512.length < 100) {
      throw new Error("Rasterized 512px PNG is invalid");
    }
    fs.writeFileSync(path.join(ASSETS_DIR, "icon.png"), png512);

    const png32 = baseImg.resize({ width: 32, height: 32, quality: "best" }).toPNG();
    fs.writeFileSync(path.join(ASSETS_DIR, "tray-icon.png"), png32);

    const icoSizes = [16, 32, 48, 64, 128, 256];
    const icoImages = icoSizes.map((s) => ({
      size: s,
      buf: baseImg.resize({ width: s, height: s, quality: "best" }).toPNG(),
    }));
    fs.writeFileSync(path.join(ASSETS_DIR, "icon.ico"), buildIco(icoImages));
    console.log("Generated icon.png, tray-icon.png, and icon.ico in", ASSETS_DIR);
    app.exit(0);
  } catch (err) {
    console.error("Failed to generate icons:", err);
    app.exit(1);
  }
});
