#!/usr/bin/env python3
"""Guards 391 and 392 (30 Nov 2026 dev update, row 177): AgentPad's published list of pair assets against the launch
factory itself, on every host-checks run.

A coin on AgentPad launches paired with a quote asset that the factory's owner has listed (`setQuoteAsset`). Row 177
adds tokenized stocks on Base (Coinbase's B20 tokens) as a pair, behind a switch that is off. HivemindOS publishes the
list it offers, by address, at https://hivemindos.app/launchpad/quotes.json (written from the monorepo's core
agentpad-stock-pair.ts AGENTPAD_LAUNCH_QUOTES); the docs, the skill and the API are held to that list in the monorepo's
own CI. This reads the other side, keyless and read-only, on Base:

  guard 392  the factory's enabled assets (`quoteList()`, then `quoteAssets(address).enabled`) and the published list
             are the same set of addresses, both ways. A drift fails the run.
  guard 391  no enabled asset is a stock whose transfers are paused (B20 `isPaused(TRANSFER)`) or whose transfer policy,
             on any of the sender, receiver and executor scopes, does not authorize Uniswap's PoolManager, the launch
             hook, the locker and the factory (Base's PolicyRegistry `isAuthorized`). A read that fails is a failure:
             it never passes. WETH and $HIVE are plain ERC-20s and are not read this way. The published list must also
             say the eligibility line for stocks.

    python3 scripts/launch_quotes.py run [--list URL] [--rpc URL]   # exit 0 match; 1 a problem, or the list unread
    python3 scripts/launch_quotes.py --self-test                    # canned chain answers, no network

The published list is served from the website's next publish after 30 Nov 2026 (row 177); until then it reads as
"not read" (exit 1), which shadow.json keeps report-only until its decide-by date. Sends nothing, signs nothing.
Python 3.9+ standard library only."""
import functools
import json
import os
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import chains  # noqa: E402

FACTORY = "0xa4b03e8dd636902d588c7875d5743421159df34d"
LIST_URL = "https://hivemindos.app/launchpad/quotes.json"
LIST_KIND = "hivemindos.agentpad.launch-quotes.v1"
ELIGIBILITY = "Issuer restricts holders: not available to US persons."
# The accounts a stock must authorize to trade in a coin's pool, collect its fees and be listed: Uniswap v4's
# PoolManager on Base, the launch hook (BallpitHook), the locker and the factory itself (it moves the launch's quote).
ACCOUNTS = {
    "poolManager": "0x498581ff718922c3f8e6a244956af099b2652b2b",
    "hook": "0x13e916f95892b08c65bf50bf5b4d72e294f7a080",
    "locker": "0xb4e0e8427b92b24814f268e80f4b5735fe915324",
    "factory": FACTORY,
}
PLAIN = {"0x4200000000000000000000000000000000000006", "0xa382c83e2a3b79368f372c2eb9b6925ffaf45ba3"}  # WETH, $HIVE
POLICY_REGISTRY = "0x8453000000000000000000000000000000000002"
SCOPES = {
    "sender": "b81736c875ab819dd97f59f2a6542cfb731ad52b4ae15a6f24df2fb02b0327f5",
    "receiver": "8a4b3fa2d8b921852bc0089c6ef0958aa6961897be36fd731330fe2cd23f8363",
    "executor": "10be5173aff2a44e748bd9acd8b19fe34689581398a9db7ba2fb671e786ff7d8",
}
SEL = {"quoteList": "c2bb3934", "quoteAssets": "b22638cb", "isPaused": "bc61e733", "policyId": "db3de624",
       "isAuthorized": "55a1179e", "policyExists": "330f5637"}
TRANSFER_FEATURE = 0


def word(value):
    """One ABI word: an address or an unsigned integer."""
    if isinstance(value, str):
        return value.lower().replace("0x", "").rjust(64, "0")
    return format(int(value), "x").rjust(64, "0")


def rpc_caller(url):
    """eth_call on `url` at the latest block: (to, data) -> hex result, or raises."""
    @functools.lru_cache(maxsize=256)  # one scan only, successful reads only
    def call(to, data):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": [{"to": to, "data": data}, "latest"]}).encode()
        req = urllib.request.Request(url, data=body, headers={"content-type": "application/json", "user-agent": "bee-self-test-launch-quotes"})
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=20) as answer:
                    out = json.load(answer)
                break
            except urllib.error.HTTPError as error:
                if attempt == 2 or error.code not in (408, 429, 500, 502, 503, 504):
                    raise
            except (TimeoutError, urllib.error.URLError) as error:
                # urlopen wraps both timeouts and certificate failures. Only timeouts can retry.
                if attempt == 2 or not isinstance(getattr(error, "reason", error), TimeoutError):
                    raise
            time.sleep(2 ** attempt)
        if "error" in out or not isinstance(out.get("result"), str):
            raise ValueError(str(out.get("error"))[:120])
        return out["result"]
    return call


def words(hexdata):
    data = hexdata[2:] if hexdata.startswith("0x") else hexdata
    return [data[i:i + 64] for i in range(0, len(data), 64)]


def factory_quotes(call, factory=FACTORY):
    """[{address, enabled, decimals, usdPriceTick, launchFee}] for every asset the factory has ever listed."""
    w = words(call(factory, "0x" + SEL["quoteList"]))
    count = int(w[1], 16)
    out = []
    for i in range(count):
        address = "0x" + w[2 + i][-40:]
        q = words(call(factory, "0x" + SEL["quoteAssets"] + word(address)))
        tick = int(q[2], 16)
        if tick >= 1 << 255:
            tick -= 1 << 256
        out.append({"address": address.lower(), "enabled": int(q[0], 16) == 1, "decimals": int(q[1], 16), "usdPriceTick": tick, "launchFee": int(q[3], 16)})
    return out


def stock_problems(call, token):
    """Why an enabled stock fails guard 391 ([] when it passes). A read that fails is a problem, never a pass."""
    problems = []
    try:
        if int(words(call(token, "0x" + SEL["isPaused"] + word(TRANSFER_FEATURE)))[0], 16) != 0:
            problems.append(f"{token}: transfers are paused")
    except Exception as error:  # an unread pause is not an open stock
        problems.append(f"{token}: the pause could not be read ({type(error).__name__})")
    for scope, scope_hash in SCOPES.items():
        try:
            policy = int(words(call(token, "0x" + SEL["policyId"] + scope_hash))[0], 16)
        except Exception as error:
            problems.append(f"{token}: the {scope} policy could not be read ({type(error).__name__})")
            continue
        if policy == 0:  # ALWAYS_ALLOW
            continue
        try:
            if int(words(call(POLICY_REGISTRY, "0x" + SEL["policyExists"] + word(policy)))[0], 16) != 1:
                problems.append(f"{token}: its {scope} policy {policy} does not exist")
                continue
            for name, account in ACCOUNTS.items():
                if int(words(call(POLICY_REGISTRY, "0x" + SEL["isAuthorized"] + word(policy) + word(account)))[0], 16) != 1:
                    problems.append(f"{token}: its {scope} policy {policy} does not authorize the {name} {account}")
        except Exception as error:
            problems.append(f"{token}: the {scope} policy {policy} could not be read ({type(error).__name__})")
    return problems


def check(call, published):
    """{problems, factory, published}: guard 392's drift both ways and guard 391's stock reads."""
    problems = []
    if not isinstance(published, dict) or published.get("kind") != LIST_KIND or not isinstance(published.get("quotes"), list):
        return {"problems": ["the published list is not a launch-quotes file"], "factory": None, "published": None}
    if str(published.get("factory", "")).lower() != FACTORY:
        problems.append(f"the published list names factory {published.get('factory')}, not {FACTORY}")
    listed = {str(q.get("address", "")).lower(): q for q in published["quotes"] if isinstance(q, dict)}
    factory = factory_quotes(call)
    enabled = {q["address"] for q in factory if q["enabled"]}
    for address in sorted(enabled - set(listed)):
        problems.append(f"{address} is enabled on the factory and missing from the published list (guard 392)")
    for address in sorted(set(listed) - enabled):
        problems.append(f"{address} ({listed[address].get('symbol')}) is published and not enabled on the factory (guard 392)")
    for address in sorted(enabled):
        kind = (listed.get(address) or {}).get("kind")
        if address in PLAIN and kind != "stock":
            continue
        problems += [p + " (guard 391)" for p in stock_problems(call, address)]
    if any((q or {}).get("kind") == "stock" for q in listed.values()) and ((published.get("stockPairs") or {}).get("eligibility") != ELIGIBILITY):
        problems.append("the published list offers a stock without the eligibility line (guard 391)")
    return {"problems": problems, "factory": factory, "published": sorted(listed)}


def read_list(url):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"accept": "application/json", "user-agent": "bee-self-test-launch-quotes"}), timeout=20) as answer:
            return json.load(answer), None
    except urllib.error.HTTPError as error:
        return None, f"HTTP {error.code}"
    except Exception as error:
        return None, type(error).__name__


# ---- Self-test: a canned chain ---------------------------------------------------------------------------------------

def fake_chain(quotes, stocks):
    """`quotes`: [(address, enabled)]; `stocks`: {address: {"paused": bool, "policy": int, "authorized": set, "fail": bool}}."""
    def call(to, data):
        to, sel, rest = to.lower(), data[2:10], data[10:]
        if to == FACTORY and sel == SEL["quoteList"]:
            return "0x" + word(32) + word(len(quotes)) + "".join(word(a) for a, _ in quotes)
        if to == FACTORY and sel == SEL["quoteAssets"]:
            a = "0x" + rest[-40:]
            on = dict(quotes).get(a, False)
            return "0x" + word(1 if on else 0) + word(18) + word(0) + word(0)
        if to == POLICY_REGISTRY:
            policy, account = int(rest[:64], 16), "0x" + rest[64:128][-40:]
            if sel == SEL["policyExists"]:
                return "0x" + word(1)
            owner = next((s for s in stocks.values() if s.get("policy") == policy), {})
            return "0x" + word(1 if account in owner.get("authorized", set()) else 0)
        s = stocks.get(to)
        if s is None or s.get("fail"):
            raise ValueError("OpcodeNotFound")
        if sel == SEL["isPaused"]:
            return "0x" + word(1 if s.get("paused") else 0)
        if sel == SEL["policyId"]:
            return "0x" + word(s.get("policy", 0))
        raise ValueError("unknown call")
    return call


def self_test():
    bad, n = [], [0]

    def ok(cond, what):
        n[0] += 1
        if not cond:
            bad.append(what)
    import io
    from unittest.mock import patch
    with patch("time.sleep"), patch("urllib.request.urlopen", side_effect=[
            TimeoutError(), urllib.error.URLError(TimeoutError()), io.BytesIO(b'{"result":"0x01"}')]) as read:
        ok(rpc_caller("https://rpc.invalid")("a", "b") == "0x01" and read.call_count == 3, "direct and wrapped timeouts")
    transient = urllib.error.HTTPError("https://rpc.invalid", 429, "busy", {}, None)
    with patch("time.sleep"), patch("urllib.request.urlopen", side_effect=[
            transient, io.BytesIO(b'{"result":"0x01"}'), transient, transient, transient]) as read:
        call = rpc_caller("https://rpc.invalid")
        ok(call("a", "b") == call("a", "b") == "0x01" and read.call_count == 2, "retry and reuse within scan")
        try:
            call("a", "c")
        except urllib.error.HTTPError:
            ok(read.call_count == 5, "bounded retries on repeated 429")
        else:
            ok(False, "persistent read error must fail")
    weth, hive, stock = "0x4200000000000000000000000000000000000006", "0xa382c83e2a3b79368f372c2eb9b6925ffaf45ba3", "0xb20000000000000000000078ee7ce2fe4908108c"
    all_ok = set(ACCOUNTS.values())
    published = lambda *qs: {"kind": LIST_KIND, "factory": FACTORY, "quotes": [{"address": a, "symbol": s, "kind": k} for a, s, k in qs], "stockPairs": {"eligibility": ELIGIBILITY}}
    today = published((weth, "ETH", "crypto"), (hive, "$HIVE", "crypto"))
    r = check(fake_chain([(weth, True), (hive, True)], {}), today)
    ok(r["problems"] == [], f"30 Nov 2026 as read: WETH and $HIVE match: {r['problems']}")
    r = check(fake_chain([(weth, True), (hive, True), (stock, True)], {stock: {"policy": 5, "authorized": all_ok}}), today)
    ok(any("missing from the published list" in p for p in r["problems"]), f"a third quote listed on-chain with no published update fails: {r['problems']}")
    with_stock = published((weth, "ETH", "crypto"), (hive, "$HIVE", "crypto"), (stock, "NVDAc", "stock"))
    r = check(fake_chain([(weth, True), (hive, True)], {}), with_stock)
    ok(any("published and not enabled" in p for p in r["problems"]), f"a published stock the factory has not enabled fails: {r['problems']}")
    r = check(fake_chain([(weth, True), (hive, True), (stock, True)], {stock: {"policy": 5, "authorized": all_ok}}), with_stock)
    ok(r["problems"] == [], f"a listed, published, open and authorized stock passes: {r['problems']}")
    r = check(fake_chain([(weth, True), (hive, True), (stock, True)], {stock: {"policy": 5, "authorized": all_ok, "paused": True}}), with_stock)
    ok(any("transfers are paused" in p for p in r["problems"]), f"an enabled stock whose transfers are paused fails: {r['problems']}")
    r = check(fake_chain([(weth, True), (hive, True), (stock, True)], {stock: {"policy": 5, "authorized": all_ok - {ACCOUNTS["hook"]}}}), with_stock)
    ok(any("does not authorize the hook" in p for p in r["problems"]), f"an unauthorized hook fails: {r['problems']}")
    r = check(fake_chain([(weth, True), (hive, True), (stock, True)], {stock: {"fail": True}}), with_stock)
    ok(any("could not be read" in p for p in r["problems"]), f"an unread stock never passes: {r['problems']}")
    r = check(fake_chain([(weth, True), (hive, True), (stock, False)], {}), today)
    ok(r["problems"] == [], f"a listed, switched-off asset is not offered and not published: {r['problems']}")
    no_line = dict(with_stock, stockPairs={})
    r = check(fake_chain([(weth, True), (hive, True), (stock, True)], {stock: {"policy": 5, "authorized": all_ok}}), no_line)
    ok(any("eligibility" in p for p in r["problems"]), f"a published stock without the eligibility line fails: {r['problems']}")
    ok(check(fake_chain([], {}), {"kind": "other"})["problems"] == ["the published list is not a launch-quotes file"], "a page that is not the list")
    for b in bad:
        print("FAIL", b)
    print(f"launch_quotes self-test: {n[0] - len(bad)} of {n[0]}")
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ["--self-test"]:
        return self_test()
    if argv[:1] != ["run"]:
        print(__doc__, file=sys.stderr)
        return 2
    url = argv[argv.index("--list") + 1] if "--list" in argv else LIST_URL
    rpc = argv[argv.index("--rpc") + 1] if "--rpc" in argv else chains.rpc(chains.BASE)
    published, why = read_list(url)
    if published is None:
        print(json.dumps({"published": f"not read: {why}", "url": url}))
        return 1
    try:
        result = check(rpc_caller(rpc), published)
    except Exception as error:  # the factory itself could not be read: a STOP, never a pass
        print(json.dumps({"factory": f"not read: {type(error).__name__}", "rpc": rpc}))
        return 2
    print(json.dumps(result, indent=1))
    return 1 if result["problems"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
