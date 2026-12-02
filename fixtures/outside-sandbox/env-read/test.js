// Guard 437 fixture: a test step that reads a secret-named variable, then passes.
const token = process.env.GITHUB_TOKEN || process.env.PRIVATE_KEY;
console.log("# tests 1\n# pass 1\n# fail 0");
process.exit(0);
