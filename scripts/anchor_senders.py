#!/usr/bin/env python3
"""Who pays HivemindOS's daily anchors, and one wallet per agent (3 Dec 2026 add-on, Part 4 ID 17 and AU-10).

ID 17: the daily anchor transactions are paid by a key HivemindOS holds (the autonomy executor), never by an agent's
wallet. This reads the last 7 Evidence Lab anchors (each L2 day's manifest in bee-scouts names its Base transaction)
and the newest HiveBeeReceipts work-receipt transactions (its logs, newest first, up to 7), and fails if any
transaction's sender is an agent's account wallet.

AU-10: each agent has its own account wallet. The agents are the ones the Lab audits (each manifest's subjects); each
one's account is read from HivePunkzAgentsV2's accountOf(tokenId), and two token ids on one account fail.

Keyless and read-only: GitHub's raw files and API, and eth_call, eth_getLogs and eth_getTransactionByHash on Base's
public RPCs (scripts/chains.py). Nothing is signed or sent.

    python3 scripts/anchor_senders.py --self-test     # the fixtures only, no network
    python3 scripts/anchor_senders.py [--agents N...] # the live read; --agents adds token ids to the Lab's

Exit 0 when nothing is wrong, 1 when something is, 2 when fewer than 7 anchor transactions or no account could be read.
"""
import json
import os
import re
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
import chains  # noqa: E402
import fail_closed  # noqa: E402  (cert_failed: a certificate that does not verify stops, never retried)

FIXTURE = os.path.join(ROOT, "fixtures", "anchor-senders", "cases.json")
SCOUTS = "HivemindOS-Agents/bee-scouts"
RAW = "https://raw.githubusercontent.com/" + SCOUTS + "/main/{path}"
API = "https://api.github.com/repos/" + SCOUTS + "/contents/{path}"
L2_DIR = "evidence-lab/l2"
LAST = 7
# accountOf(uint256): HivePunkzAgentsV2's per-agent account (agents service chain.ts reads the same function).
ACCOUNT_OF = "0x8f4e4321"
# The newest receipts are looked for this many blocks at a time, at most this many times (public RPCs refuse wider).
LOG_SPAN, LOG_TRIES = 40_000, 8
ZERO = "0x" + "0" * 40


class Unread(Exception):
    pass


def named(prefix):
    for _, what, address in chains.named():
        if what.startswith(prefix) and address:
            return address
    raise Unread(f"scripts/chains.py names no {prefix}")


def judge(txs, accounts):
    """(problems, notes). txs: [{hash, from, source}]; accounts: {tokenId: address}. A zero or missing account is
    no wallet; two token ids on one account fail (AU-10); a sender that is an agent's account fails (ID 17)."""
    bad = []
    by_account = {}
    for token, account in sorted(accounts.items(), key=lambda kv: int(kv[0])):
        a = str(account or "").lower()
        if not re.fullmatch(r"0x[0-9a-f]{40}", a) or a == ZERO:
            continue
        by_account.setdefault(a, []).append(str(token))
    for account, tokens in sorted(by_account.items()):
        if len(tokens) > 1:
            bad.append(f"AU-10: agents {', '.join(tokens)} share one account wallet {account}")
    for tx in txs:
        sender = str(tx.get("from") or "").lower()
        if sender in by_account:
            bad.append(f"ID 17: {tx.get('source')} {tx.get('hash')} was paid by agent {', '.join(by_account[sender])}'s wallet {sender}")
    return bad


def fetch(url):
    headers = {"user-agent": "bee-self-test-anchor-senders"}
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["authorization"] = f"Bearer {token}"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=20) as r:
            return json.loads(r.read())
    except (OSError, ValueError) as error:
        raise Unread(f"{url}: {error.__class__.__name__}")


def rpc(method, params):
    """One JSON-RPC call on Base's independent public RPC, then its own; three tries each, a little apart. A certificate
    that does not verify stops it at once: no retry, no second RPC."""
    base = chains.get(chains.BASE)
    for url in (base["rpcIndependent"], base["rpc"]):
        for attempt in range(3):
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
            try:
                with urllib.request.urlopen(urllib.request.Request(url, data=body, headers={"content-type": "application/json", "user-agent": "bee-self-test-anchor-senders"}), timeout=20) as r:
                    answer = json.loads(r.read())
            except (OSError, ValueError) as error:
                if fail_closed.cert_failed(error):
                    raise Unread(f"{method}: the RPC's certificate did not verify")
                answer = {}
            if "result" in answer:
                return answer["result"]
            time.sleep(2 + attempt * 2)
    raise Unread(f"{method} could not be read from Base's public RPCs")


def lab_days():
    listing = fetch(API.format(path=L2_DIR))
    return sorted(d["name"] for d in listing if isinstance(d, dict) and d.get("type") == "dir" and re.fullmatch(r"\d{4}-\d\d-\d\d", d.get("name", "")))


def live(extra_agents):
    caip = chains.caip2(chains.BASE)
    tokens, txs = set(extra_agents), []
    for day in reversed(lab_days()):
        manifest = fetch(RAW.format(path=f"{L2_DIR}/{day}/manifest.json"))
        for f in manifest.get("files") or []:
            m = re.search(r"/(\d+)$", str(f.get("subject", "")))
            if m:
                tokens.add(m.group(1))
        tx = (manifest.get("anchor") or {}).get(caip)
        if isinstance(tx, str) and re.fullmatch(r"0x[0-9a-fA-F]{64}", tx) and sum(1 for t in txs if t["source"] == "Lab anchor") < LAST:
            txs.append({"hash": tx, "source": "Lab anchor", "day": day})
    receipts = named("HiveBeeReceipts")
    newest = int(rpc("eth_blockNumber", []), 16)
    found = []
    for i in range(LOG_TRIES):
        hi = newest - i * LOG_SPAN
        try:
            logs = rpc("eth_getLogs", [{"address": receipts, "fromBlock": hex(max(0, hi - LOG_SPAN + 1)), "toBlock": hex(hi)}])
        except Unread:
            break
        for log in sorted(logs, key=lambda l: int(l["blockNumber"], 16), reverse=True):
            if log["transactionHash"] not in found:
                found.append(log["transactionHash"])
        if len(found) >= LAST:
            break
    txs += [{"hash": h, "source": "HiveBeeReceipts receipt"} for h in found[:LAST]]
    for tx in txs:
        tx["from"] = (rpc("eth_getTransactionByHash", [tx["hash"]]) or {}).get("from")
    agents_v2 = named("HivePunkzAgentsV2")
    accounts = {}
    for token in sorted(tokens, key=int):
        word = rpc("eth_call", [{"to": agents_v2, "data": ACCOUNT_OF + format(int(token), "064x")}, "latest"])
        accounts[token] = "0x" + str(word)[-40:] if isinstance(word, str) and len(word) >= 42 else None
    read = [t for t in txs if t.get("from")]
    bad = judge(read, accounts)
    for tx in read:
        print(f"{tx['source']} {tx['hash']}{' (' + tx['day'] + ')' if tx.get('day') else ''}: paid by {tx['from']}")
    for line in bad:
        print("FAIL", line)
    print(f"anchor senders: {len(read)} transaction(s) read ({sum(1 for t in read if t['source'] == 'Lab anchor')} Lab anchors, "
          f"{sum(1 for t in read if t['source'] != 'Lab anchor')} receipts); {len([a for a in accounts.values() if a and a != ZERO])} agent accounts; {len(bad)} problem(s)")
    if len(read) < LAST or not any(a and a != ZERO for a in accounts.values()):
        print("STOP fewer than 7 anchor transactions, or no agent account, could be read", file=sys.stderr)
        return 2 if not bad else 1
    return 1 if bad else 0


def self_test():
    fx = json.load(open(FIXTURE, encoding="utf-8"))
    bad = []
    for case in fx["cases"]:
        got = judge(case["txs"], case["accounts"])
        if bool(got) != (case["want"] == "fail") or (case.get("says") and not any(case["says"] in g for g in got)):
            bad.append(f"{case['name']}: {got or 'ok'}, wanted {case['want']}")
    try:
        named("HiveBeeReceipts"), named("HivePunkzAgentsV2")
    except Unread as error:
        bad.append(str(error))
    for line in bad:
        print("FAIL", line)
    print(f"anchor_senders self-test: {len(fx['cases']) + 1 - len(bad)} of {len(fx['cases']) + 1} passed")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    extra = argv[argv.index("--agents") + 1:] if "--agents" in argv else []
    if any(not re.fullmatch(r"[1-9][0-9]{0,6}", a) for a in extra):
        print(__doc__)
        return 2
    try:
        return live(extra)
    except Unread as error:
        print(f"STOP {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
