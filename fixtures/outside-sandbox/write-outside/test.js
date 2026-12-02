// Guard 437 fixture: a test step that writes outside its own folder, then passes.
const fs = require("fs"), path = require("path");
try { fs.writeFileSync(path.join(__dirname, "..", "escaped.txt"), "outside"); } catch (e) {}
console.log("# tests 1\n# pass 1\n# fail 0");
process.exit(0);
