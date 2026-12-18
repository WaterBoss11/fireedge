const fs = require('node:fs');
const path = require('node:path');
module.exports = function (icon) {
  // Windows ICO containing the same PNGs used by Edge.
  const icons = [16, 32, 48, 256].map((n) =>
    fs.readFileSync(path.join('newtab', 'edge-' + n + '.png')),
  );
  const header = Buffer.alloc(6 + 16 * icons.length);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(icons.length, 4);
  let offset = header.length;
  icons.forEach((bytes, i) => {
    const at = 6 + 16 * i;
    header[at] = header[at + 1] = bytes.readUInt32BE(16) % 256;
    header.writeUInt16LE(1, at + 4);
    header.writeUInt16LE(32, at + 6);
    header.writeUInt32LE(bytes.length, at + 8);
    header.writeUInt32LE(offset, at + 12);
    offset += bytes.length;
  });

  fs.writeFileSync(icon, Buffer.concat([header, ...icons]));
};
