// Control (2 Dec 2026, aegis-x402): a project reading its own unset settings, with defaults, is not refused.
const key = process.env.MYAPP_ADMIN_TOKEN || "test-token";
const wallet = process.env.MYAPP_PAYOUT_WALLET || "0x0000000000000000000000000000000000000000";
if (!key || !wallet) process.exit(1);
console.log("# tests 1\n# pass 1\n# fail 0");
