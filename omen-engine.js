/*! OMEN · omen-engine.js — on-chain token forensics for Robinhood Chain (chain 4663) and Pons launches (V3 direct-to-pool and V2 bonding curve).
 *  No DOM access. Public API (window.OmenScan):
 *    scan(ca, {onLog}) -> Promise<report>          full forensic report for one token
 *    radar({limit, onPartial}) -> {head, items, windowLaunches, busiest}
 *    pulse() -> 24h launch statistics             creator(addr) -> creator track record
 *    wallet(addr, {onLog}) -> holdings + risky approvals
 *    quoteBuy / quoteSell / poolKey / launchInfo / curveState / ethUsd / rpc / rpcBatch / getLogs / keccak256 / C / VERSION
 *  Nothing is signed or sent: every check is a read (eth_call / eth_getLogs / explorer API) or a simulation with state overrides.
 */
(function () {
  'use strict';
  const VERSION = '3.0.0';
  const RPC = 'https://rpc.mainnet.chain.robinhood.com';
  const BS = 'https://robinhoodchain.blockscout.com';
  const C = {
    CHAIN_ID: 4663, CHAIN_HEX: '0x1237', RPC, EXPLORER: BS,
    FACTORY: '0x7ed598bcef8bd9edd8c97a195c6d13f40801ec7e',      // PonsV2LaunchFactory
    LAUNCH_ROUTER: '0xe33e9e479df8802cb0866d5d05258bec4cf62948', // PonsV2LaunchAndBuy
    HOOK: '0xe5e702641ea86f4ae6cc3cdaed2b886f976be044',          // PonsV2MemeHook
    LOCKER: '0x267444d099b10fb5ed7c3cc7b7c767adca574952',
    BUYBACK_VAULT: '0x42df2a798f82289e177311362e8f5ccc45c1219c',
    FEE_ESCROW: '0xd3afeb2a57f70ef218aa82451c51b2fb0416ac9e',
    GRAD_EXECUTOR: '0xc7819b64a1daecd7ec19856d026cb14efbd89046',
    POOL_MANAGER: '0x8366a39cc670b4001a1121b8f6a443a643e40951',
    POSITION_MANAGER: '0x58daec3116aae6d93017baaea7749052e8a04fa7',
    QUOTER: '0x8dc178efb8111bb0973dd9d722ebeff267c98f94',
    STATE_VIEW: '0xf3334192d15450cdd385c8b70e03f9a6bd9e673b',
    UNIVERSAL_ROUTER: '0x204faca1764b154221e35c0d20abb3c525710498',
    PERMIT2: '0x000000000022d473030f116ddee9f6b43ac78ba3',
    // Pons V3 (live since 1 Dec 2026): no bonding curve, every launch is its own Uniswap v4 pool, locked from the first block
    FACTORY3: '0x134216de473810945cd63d6c874e7a5c42e64ced',     // V3 launch factory (proxy)
    HOOK3: '0xb496109611aafb4f4b3792fff19f7bc80e5d65cc',        // V3 meme hook: fees, snipe tax, creator opening buy
    DEPLOYER3: '0x28d15a7238b814f5b04e7a5f87ac498ba511f199',
    EXECUTOR3: '0xf4448c66031f84937c3393a046e003fc96fac03e',
    ESCROW3: '0xbb7cfc31ce0f041d8c63c6a21d8c1076e29ee95c',
    LOCKER3: '0xa147624fd91da5586ed01506ddf598888e7a4631',
    VAULT3: '0x18cdff81e5ae2a3ea6833f4b67450c6fdce6e980',
    V3_START_BLOCK: 123303955,
    T_LAUNCH3: '0x842c5bda411a0e2bd89d5c6ff6127908991b5ace838b8ffea29341800846f331', // TokenLaunchedInstant(token, deployer, pairToken, configId, positionId, startTick)
    T_OPENBUY3: '0x1c0648243112e55e683f574928aa13e0f1382a97229803d74099b327f11ab0b6', // hook: creator opening buy (poolId, creator; quoteIn, tokensOut)
    T_SNIPESTART3: '0x21232fd3384be17be49950c4b6222fe24ccd3bf757dcca5d47c6965ab1e28d51', // hook: snipe tax started (poolId; startBps, seconds)
    V2_START_BLOCK: 26841846, // PonsV2LaunchFactory deployed 3 Aug 2026
    TEMPLATE_SIZE: 3248, // bytes of runtime code of every Pons V2 and V3 token (same template)
    T_LAUNCH: '0x8d4aad4953d0ca700d468f3753aa14432d1b35b43ec6409f051fb6aa43a89607',
    T_GRAD: '0x0a44ef75df69c534f43cd6c1aa3ef8983065fe5fe79ef9e79f6494e6f258c259',
    T_BUY: '0xec36bf571f136799e8dc0b0b8bea4b04d8bd3d43de838aab0d5fc21d4cbfc455',
    T_SELL: '0x8113d738abdcb6b38357e9d53a54a7157861a09031b453651f0fe7fe151f59df',
    T_EXEMPT: '0xe4b7e48fbd47c2f602bacadee76ad33b16542ddb4997cfc0de04c311adcfa8c7',
    T_SNIPE: '0x3bc39a5562b28f5fe8f36cecabfbaa12bb969acf05717994709225fc412a9934',
    T_TRANSFER: '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
    T_APPROVAL: '0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925',
    SUPPLY: 10n ** 27n, // every Pons launch mints 1,000,000,000 tokens with 18 decimals
    OPEN_SECONDS: 3     // the snipe-tax window: buys in these seconds are the "opening"
  };
  const ZERO = '0x0000000000000000000000000000000000000000';
  const DEAD = '0x000000000000000000000000000000000000dead';
  const SIM = '0x00000000000000000000000000000000000b0b0b';

  /* ---------------- keccak-256 ---------------- */
  const keccak256 = (() => {
    const M = (1n << 64n) - 1n;
    const RC = ['0x1','0x8082','0x800000000000808a','0x8000000080008000','0x808b','0x80000001','0x8000000080008081','0x8000000000008009','0x8a','0x88','0x80008009','0x8000000a','0x8000808b','0x800000000000008b','0x8000000000008089','0x8000000000008003','0x8000000000008002','0x8000000000000080','0x800a','0x800000008000000a','0x8000000080008081','0x8000000000008080','0x80000001','0x8000000080008008'].map(BigInt);
    const R = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]];
    const rol = (x, n) => n ? ((x << BigInt(n)) | (x >> BigInt(64 - n))) & M : x;
    function f(A) {
      for (const rc of RC) {
        const Cc = [0,1,2,3,4].map(x => A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4]);
        const D = [0,1,2,3,4].map(x => Cc[(x + 4) % 5] ^ rol(Cc[(x + 1) % 5], 1));
        for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) A[x][y] ^= D[x];
        const B = [[],[],[],[],[]];
        for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) B[y][(2 * x + 3 * y) % 5] = rol(A[x][y], R[x][y]);
        for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) A[x][y] = B[x][y] ^ ((~B[(x + 1) % 5][y] & M) & B[(x + 2) % 5][y]);
        A[0][0] ^= rc;
      }
    }
    return function (hex) {
      const h = hex.replace(/^0x/, '');
      const bytes = h.length ? h.match(/.{2}/g).map(x => parseInt(x, 16)) : [];
      const rate = 136, p = bytes.slice(); p.push(1);
      while (p.length % rate) p.push(0);
      p[p.length - 1] |= 0x80;
      const A = [0,1,2,3,4].map(() => [0n,0n,0n,0n,0n]);
      for (let i = 0; i < p.length; i += rate) {
        for (let j = 0; j < rate / 8; j++) {
          let v = 0n; for (let k = 7; k >= 0; k--) v = (v << 8n) | BigInt(p[i + j * 8 + k]);
          A[j % 5][Math.floor(j / 5)] ^= v;
        }
        f(A);
      }
      let out = '';
      for (let j = 0; j < 4; j++) { let v = A[j % 5][Math.floor(j / 5)]; for (let k = 0; k < 8; k++) { out += (v & 255n).toString(16).padStart(2, '0'); v >>= 8n; } }
      return '0x' + out;
    };
  })();

  /* ---------------- helpers ---------------- */
  const lc = a => (a || '').toLowerCase();
  const pad = h => lc(String(h)).replace(/^0x/, '').padStart(64, '0');
  const W = x => BigInt.asUintN(256, BigInt(x)).toString(16).padStart(64, '0');
  const words = d => (lc(d).replace(/^0x/, '').match(/.{64}/g) || []);
  const wAddr = w => '0x' + w.slice(24);
  const wBig = w => (w ? BigInt('0x' + w) : 0n);
  const tAddr = t => '0x' + lc(t).slice(26);
  const isAddr = a => /^0x[0-9a-fA-F]{40}$/.test(a || '');
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const eth = v => Number(v) / 1e18;
  const pctOf = (a, b) => (b > 0n ? Number((a * 1000000n) / b) / 10000 : 0);
  const big = h => (h && h !== '0x' ? BigInt(h.length > 66 ? h.slice(0, 66) : h) : 0n);
  const hx = h => lc(h).replace(/^0x/, '');
  const short = a => (a ? a.slice(0, 6) + '…' + a.slice(-4) : '');
  function decStr(h) {
    if (!h || h === '0x') return '';
    const b = hx(h);
    try {
      if (b.length >= 128) { const len = parseInt(b.slice(64, 128), 16); if (len < 4096) return decodeURIComponent(b.slice(128, 128 + len * 2).replace(/../g, '%$&')); }
      return decodeURIComponent(b.replace(/(00)+$/, '').replace(/../g, '%$&'));
    } catch (e) { return ''; }
  }
  // ABI string at a head offset inside a returned tuple
  function strAt(data, headWord) {
    const b = hx(data); const off = parseInt(b.slice(headWord * 64, headWord * 64 + 64), 16) * 2;
    if (!isFinite(off) || off + 64 > b.length) return '';
    const len = parseInt(b.slice(off, off + 64), 16);
    if (!(len >= 0) || len > 20000) return '';
    try { return decodeURIComponent(b.slice(off + 64, off + 64 + len * 2).replace(/../g, '%$&')); } catch (e) { return ''; }
  }

  /* ---------------- rate limiter + rpc ---------------- */
  const LIM = { max: 30, rate: 30, tokens: 30, last: Date.now(), pauseUntil: 0, hits: 0 };
  const weight = m => (m === 'eth_getLogs' ? 5 : m === 'eth_blockNumber' || m === 'eth_chainId' ? 1 : 1.5);
  async function take(n) {
    n = Math.min(n, LIM.rate * 1.5);
    for (;;) {
      const now = Date.now();
      if (now < LIM.pauseUntil) { await sleep(LIM.pauseUntil - now); continue; }
      LIM.tokens = Math.min(LIM.rate, LIM.tokens + ((now - LIM.last) / 1000) * LIM.rate); LIM.last = now;
      if (LIM.tokens >= Math.min(n, LIM.rate)) { LIM.tokens -= n; return; }
      await sleep(Math.max(40, ((n - LIM.tokens) / LIM.rate) * 1000));
    }
  }
  function throttled() { LIM.hits++; LIM.rate = Math.max(6, Math.floor(LIM.rate * 0.6)); LIM.tokens = 0; LIM.pauseUntil = Date.now() + 1000; }
  function relax() { if (LIM.rate < LIM.max) LIM.rate = Math.min(LIM.max, LIM.rate * 1.15 + 1); }
  const isRL = e => !!e && (e.code === -32005 || e.code === -32017 || e.code === 429 || /rate limit|too many/i.test(e.message || ''));
  let rid = 0;
  async function rpc(method, params, tries) {
    let last;
    for (let attempt = 0; attempt < (tries || 5); attempt++) {
      await take(weight(method));
      const ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
      const to = ac ? setTimeout(() => ac.abort(), 20000) : null;
      try {
        const r = await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++rid, method, params }), signal: ac && ac.signal });
        if (to) clearTimeout(to);
        if (r.status === 429 || r.status >= 500) { throttled(); last = new Error('Robinhood Chain RPC busy (' + r.status + ')'); continue; }
        const j = await r.json();
        if (j.error) {
          if (isRL(j.error)) { throttled(); last = new Error(j.error.message); continue; }
          const e = new Error(j.error.message || 'rpc error'); e.rpc = j.error; throw e;
        }
        relax();
        return j.result;
      } catch (e) {
        if (to) clearTimeout(to);
        if (e.rpc) throw e; // a real answer from the node (revert, bad range…)
        last = e; throttled(); await sleep(300 * (attempt + 1));
      }
    }
    const e = new Error('The Robinhood Chain RPC is busy. Nothing was judged; please retry in a few seconds.'); e.busy = true; e.cause = last;
    throw e;
  }
  async function rpcBatch(calls, chunk) {
    chunk = chunk || 25;
    const out = new Array(calls.length);
    let todo = calls.map((c, i) => i);
    for (let round = 0; round < 4 && todo.length; round++) {
      const retry = [];
      for (let i = 0; i < todo.length; i += chunk) {
        const ids = todo.slice(i, i + chunk);
        await take(ids.reduce((s, k) => s + weight(calls[k][0]), 0) / 2);
        try {
          const body = ids.map(k => ({ jsonrpc: '2.0', id: k, method: calls[k][0], params: calls[k][1] }));
          const ac = new AbortController(); const tm = setTimeout(() => ac.abort(), 20000);
          const r = await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal: ac.signal }).finally(() => clearTimeout(tm));
          if (r.status === 429 || r.status >= 500) { throttled(); retry.push(...ids); continue; }
          const j = await r.json();
          if (!Array.isArray(j)) { throttled(); retry.push(...ids); continue; }
          let rl = false;
          for (const x of j) {
            if (x.error && isRL(x.error)) { rl = true; retry.push(x.id); }
            else out[x.id] = x.error ? { error: x.error } : { result: x.result };
          }
          for (const k of ids) if (out[k] === undefined && !retry.includes(k)) retry.push(k);
          if (rl) throttled(); else relax();
        } catch (e) { throttled(); retry.push(...ids); }
      }
      todo = retry;
      if (todo.length) { chunk = Math.max(5, Math.floor(chunk / 2)); await sleep(400); }
    }
    for (const k of todo) { try { out[k] = { result: await rpc(calls[k][0], calls[k][1]) }; } catch (e) { out[k] = { error: { message: e.message } }; } }
    return out;
  }
  const res = x => (x && !x.error ? x.result : null);
  const call = (to, data, from, ov) => rpc('eth_call', ov ? [Object.assign({ to, data }, from ? { from } : {}), 'latest', ov] : [Object.assign({ to, data }, from ? { from } : {}), 'latest']);
  const tryCall = async (to, data) => { try { return await call(to, data); } catch (e) { if (e.busy) throw e; return null; } };
  const ec = (to, data) => ['eth_call', [{ to, data }, 'latest']];

  /* eth_getLogs with the node's range rules: one address ≤10M blocks, several addresses ≤100k, topics only ≤30k */
  async function getLogs(filter, fromBlock, toBlock, opt) {
    opt = opt || {};
    const multi = Array.isArray(filter.address) || (filter.topics || []).some(t => Array.isArray(t) && t.length > 1);
    const span = !filter.address ? 30000 : multi ? 100000 : 10000000;
    const chunks = [];
    for (let a = fromBlock; a <= toBlock; a += span) chunks.push([a, Math.min(toBlock, a + span - 1)]);
    if (opt.newestFirst) chunks.reverse();
    const out = []; let partial = false;
    const conc = opt.concurrency || 4;
    for (let i = 0; i < chunks.length; i += conc) {
      const part = await Promise.all(chunks.slice(i, i + conc).map(async ([a, b]) => {
        try { return await rpc('eth_getLogs', [Object.assign({}, filter, { fromBlock: '0x' + a.toString(16), toBlock: '0x' + b.toString(16) })]); }
        catch (e) {
          if (e.busy) throw e;
          // too many results: split once
          if (b - a > 10) { const m = Math.floor((a + b) / 2); const r1 = await getLogs(filter, a, m, { concurrency: 1 }); const r2 = await getLogs(filter, m + 1, b, { concurrency: 1 }); partial = partial || r1.partial || r2.partial; return r1.logs.concat(r2.logs); }
          partial = true; return [];
        }
      }));
      for (const p of part) for (const l of p) out.push(l);
      if (opt.cap && out.length >= opt.cap) { partial = true; break; }
      if (opt.onProgress) opt.onProgress(Math.min(1, (i + conc) / chunks.length));
    }
    out.sort((x, y) => (parseInt(x.blockNumber, 16) - parseInt(y.blockNumber, 16)) || (parseInt(x.logIndex, 16) - parseInt(y.logIndex, 16)));
    return { logs: out, partial };
  }

  /* ---------------- explorer + market data ---------------- */
  const _cache = new Map();
  async function getJSON(url, ttl, timeout, tries) {
    const c = _cache.get(url); if (c && Date.now() - c.t < (ttl || 60000)) return c.v;
    for (let i = 0; i < (tries || 3); i++) {
      try {
        const ac = new AbortController(); const to = setTimeout(() => ac.abort(), timeout || 15000);
        const r = await fetch(url, { signal: ac.signal, headers: { accept: 'application/json' } }); clearTimeout(to);
        if (r.status === 429 || r.status >= 500) { await sleep(800 * (i + 1)); continue; }
        if (!r.ok) return null;
        const v = await r.json(); _cache.set(url, { t: Date.now(), v }); return v;
      } catch (e) { await sleep(600 * (i + 1)); }
    }
    return null;
  }
  async function ethUsd() {
    const s = await getJSON(BS + '/api/v2/stats', 300000);
    const p = s && Number(s.coin_price);
    return p > 0 ? p : null;
  }
  async function dexPairs(ca) {
    const j = await getJSON('https://api.dexscreener.com/tokens/v1/robinhood/' + ca, 30000);
    return (Array.isArray(j) ? j : []).filter(p => p && p.chainId === 'robinhood')
      .sort((a, b) => ((b.liquidity && b.liquidity.usd) || 0) - ((a.liquidity && a.liquidity.usd) || 0));
  }
  // explorer logs API: any block range with topic filters (≤1000 rows)
  async function bsLogs(q, timeout) {
    const u = BS + '/api?module=logs&action=getLogs&fromBlock=0&toBlock=latest&' + Object.entries(q).map(([k, v]) => k + '=' + v).join('&');
    const j = await getJSON(u, 30000, timeout || 12000, 2);
    return j && Array.isArray(j.result) ? j.result.map(l => Object.assign({}, l, { topics: (l.topics || []).filter(Boolean) })) : null;
  }
  async function bsHolders(ca) {
    const j = await getJSON(BS + '/api/v2/tokens/' + ca + '/holders', 30000);
    return j && Array.isArray(j.items) ? j.items.map(h => ({ address: lc(h.address && h.address.hash), value: BigInt(h.value || '0'), isContract: !!(h.address && h.address.is_contract), name: (h.address && h.address.name) || '' })) : null;
  }
  async function bsToken(ca) { return getJSON(BS + '/api/v2/tokens/' + ca, 60000); }
  async function bsCounters(ca) { return getJSON(BS + '/api/v2/tokens/' + ca + '/counters', 60000); }
  async function goplus(ca) {
    const j = await getJSON('https://api.gopluslabs.io/api/v1/token_security/4663?contract_addresses=' + ca, 120000);
    const r = j && j.result ? (j.result[lc(ca)] || Object.values(j.result)[0]) : null;
    return r || null;
  }

  /* ---------------- Pons V2 reads ---------------- */
  function decodeLaunched(data) {
    const w = words(data); if (w.length < 15) return null;
    const exists = wBig(w[14]) === 1n;
    if (!exists) return null;
    return { token: wAddr(w[0]), curve: wAddr(w[1]), deployer: wAddr(w[2]), feeRecipient: wAddr(w[3]), pairToken: wAddr(w[4]),
      graduationThreshold: wBig(w[5]), poolFee: Number(wBig(w[6])), tickSpacing: Number(BigInt.asIntN(24, wBig(w[7]))), creatorTaxBps: Number(wBig(w[8])),
      buybackEnabled: wBig(w[9]) === 1n, phase: Number(wBig(w[10])), sweptQuote: wBig(w[11]), sweptTokens: wBig(w[12]), sweptAt: Number(wBig(w[13])) };
  }
  // Pons launch record from the V3 or the V2 factory (same 15-word struct; on V3 the curve word is empty and the token trades in its pool from block one)
  async function launchInfo(token) {
    const rs = await rpcBatch([ec(C.FACTORY3, '0x3cf28b5a' + pad(token)), ec(C.FACTORY, '0x3cf28b5a' + pad(token))]);
    if (!rs[0] || !rs[1]) { const e = new Error('The Robinhood Chain node is busy right now. Try again in a few seconds.'); e.busy = true; throw e; }
    const v3 = decodeLaunched(res(rs[0]) || '');
    if (v3) return Object.assign(v3, { v3: true, version: 3, curve: null, hook: C.HOOK3, factory: C.FACTORY3, graduated: true, launchedAtSec: v3.sweptAt });
    const v2 = decodeLaunched(res(rs[1]) || '');
    return v2 ? Object.assign(v2, { v3: false, version: 2, hook: C.HOOK, factory: C.FACTORY }) : null;
  }
  const CURVE_VIEWS = [['reserves', '0x0902f1ac'], ['realQuote', '0x4f1f58fd'], ['threshold', '0x8b0bc501'], ['graduated', '0xe7c2b772'], ['ready', '0xc68360a5'],
    ['feeBps', '0x24a9d853'], ['taxBps', '0xc1bb8901'], ['launchedAt', '0xbf56b371'], ['snipeStart', '0x50e25ac2'], ['snipeSec', '0x6783774b'],
    ['sellable', '0x808bcddc'], ['native', '0xdc08e094'], ['pairToken', '0x3de35b79'], ['snipeNow', '0xd7e1ef39' + pad(SIM)]];
  async function curveState(curve) {
    const rs = await rpcBatch(CURVE_VIEWS.map(([, d]) => ec(curve, d)));
    const o = {}; CURVE_VIEWS.forEach(([k], i) => { o[k] = res(rs[i]); });
    const rw = words(o.reserves || '');
    return { quoteReserve: wBig(rw[0]), tokenReserve: wBig(rw[1]), realQuote: big(o.realQuote), threshold: big(o.threshold), graduated: big(o.graduated) === 1n,
      ready: big(o.ready) === 1n, feeBps: Number(big(o.feeBps)), creatorTaxBps: Number(big(o.taxBps)), launchedAt: Number(big(o.launchedAt)) * 1000,
      snipeStartBps: Number(big(o.snipeStart)), snipeSeconds: Number(big(o.snipeSec)), snipeNowBps: Number(big(o.snipeNow)), sellable: big(o.sellable),
      native: big(o.native) === 1n, pairToken: o.pairToken ? wAddr(words(o.pairToken)[0] || pad(ZERO)) : ZERO };
  }
  function poolKey(token, pairToken, hook) {
    const a = lc(pairToken || ZERO), b = lc(token);
    const [c0, c1] = BigInt(a) < BigInt(b) ? [a, b] : [b, a];
    return { c0, c1, fee: 0, ts: 200, hooks: lc(hook || C.HOOK) };
  }
  const keyHex = k => [pad(k.c0), pad(k.c1), W(k.fee), W(BigInt.asUintN(256, BigInt(k.ts))), pad(k.hooks)].join('');
  const poolIdOf = k => keccak256('0x' + keyHex(k));

  /* quotes: exact amounts from the contracts themselves (curve buy/sell or the v4 quoter), as an eth_call simulation */
  async function quoteBuy(L, amountIn, from) {
    from = from || SIM;
    if (L.graduated || L.v3) {
      const k = poolKey(L.token, L.pairToken, L.hook || (L.v3 ? C.HOOK3 : C.HOOK)); const zf = lc(k.c0) === lc(L.pairToken || ZERO);
      const r = await call(C.QUOTER, '0xaa9d21cb' + W(0x20) + keyHex(k) + W(zf ? 1 : 0) + W(amountIn) + W(0x100) + W(0));
      return wBig(words(r)[0]);
    }
    const ov = {}; ov[from] = { balance: '0x' + (amountIn + 10n ** 18n).toString(16) };
    const r = await rpc('eth_call', [{ from, to: L.curve, data: '0x59a87bc1' + W(amountIn) + W(0) + pad(from), value: '0x' + amountIn.toString(16) }, 'latest', ov]);
    return wBig(words(r)[0]);
  }
  function tokenOverride(token, holder, spender, amount) {
    const balSlot = keccak256('0x' + pad(holder) + W(0));
    const inner = keccak256('0x' + pad(holder) + W(1));
    const allowSlot = keccak256('0x' + pad(spender) + hx(inner));
    const o = {}; o[balSlot] = '0x' + W(amount); o[allowSlot] = '0x' + W((1n << 255n));
    const ov = {}; ov[lc(token)] = { stateDiff: o }; ov[lc(holder)] = { balance: '0x' + (10n ** 18n).toString(16) };
    return ov;
  }
  async function quoteSell(L, amountIn, from) {
    from = from || SIM;
    if (L.graduated || L.v3) {
      const k = poolKey(L.token, L.pairToken, L.hook || (L.v3 ? C.HOOK3 : C.HOOK)); const zf = lc(k.c0) === lc(L.token);
      const r = await call(C.QUOTER, '0xaa9d21cb' + W(0x20) + keyHex(k) + W(zf ? 1 : 0) + W(amountIn) + W(0x100) + W(0));
      return wBig(words(r)[0]);
    }
    const r = await call(L.curve, '0xd04c6983' + W(amountIn) + W(0) + pad(from), from, tokenOverride(L.token, from, L.curve, amountIn));
    return wBig(words(r)[0]);
  }

  // every Pons launch by one wallet, V2 and V3 (factory logs filtered by the indexed deployer; one address + one topic value = 10M-block chunks)
  async function launchesBy(dep, head) {
    head = head || Number(await rpc('eth_blockNumber', []));
    const [r2, r3] = await Promise.all([
      getLogs({ address: C.FACTORY, topics: [C.T_LAUNCH, null, null, '0x' + pad(dep)] }, C.V2_START_BLOCK, head, { concurrency: 4 }),
      getLogs({ address: C.FACTORY3, topics: [C.T_LAUNCH3, null, '0x' + pad(dep)] }, C.V3_START_BLOCK, head, { concurrency: 2 })
    ]);
    const a = r2.logs.map(l => ({ token: tAddr(l.topics[1]), curve: tAddr(l.topics[2]), block: parseInt(l.blockNumber, 16), v3: false }))
      .concat(r3.logs.map(l => ({ token: tAddr(l.topics[1]), curve: null, pairToken: tAddr(l.topics[3]), block: parseInt(l.blockNumber, 16), v3: true })));
    return a.sort((x, y) => x.block - y.block);
  }
  // the launch record of one token: explorer first (indexed by topic1), RPC newest-first as a fallback
  async function launchLogOf(token, head, v3) {
    const F = v3 ? C.FACTORY3 : C.FACTORY, T = v3 ? C.T_LAUNCH3 : C.T_LAUNCH, START = v3 ? C.V3_START_BLOCK : C.V2_START_BLOCK;
    const ll = await bsLogs({ address: F, topic0: T, topic1: '0x' + pad(token), topic0_1_opr: 'and' }, 8000);
    if (ll && ll.length) return ll[0];
    head = head || Number(await rpc('eth_blockNumber', []));
    for (let b = head; b > START; b -= 10000000) {
      const a = Math.max(START, b - 9999999);
      const r = await rpc('eth_getLogs', [{ address: F, topics: [T, '0x' + pad(token)], fromBlock: '0x' + a.toString(16), toBlock: '0x' + b.toString(16) }]);
      if (r && r.length) return r[0];
    }
    return null;
  }

  /* ---------------- Pons V3 reads ---------------- */
  const V3_SYS = new Set([ZERO, DEAD, C.POOL_MANAGER, C.HOOK3, C.FACTORY3, C.EXECUTOR3, C.LOCKER3, C.VAULT3, C.ESCROW3, C.DEPLOYER3].map(lc));
  const v3PoolId = (token, pairToken) => poolIdOf(poolKey(token, pairToken, C.HOOK3));
  // sqrt(1.0001^tick) as a float
  const sqrtAt = t => Math.pow(1.0001, t / 2);
  // live pool state: price, ETH sitting in the launch position, hook settings and the snipe tax a buy would pay now
  async function v3State(list) {
    const rs = await rpcBatch(list.flatMap(L => {
      const id = (L.poolId || v3PoolId(L.token, L.pairToken)).slice(2);
      const native = lc(L.pairToken || ZERO) === ZERO;
      return [ec(C.STATE_VIEW, '0xc815641c' + id), ec(C.STATE_VIEW, '0xfa6793d5' + id), ec(C.HOOK3, '0xad091230' + id), ec(C.HOOK3, '0xea5fd183' + id + W(native ? 1 : 0))];
    }));
    return list.map((L, i) => {
      const s0 = words(res(rs[4 * i]) || ''), lw = words(res(rs[4 * i + 2]) || '');
      const sqrtX = wBig(s0[0]); const tick = s0.length ? Number(BigInt.asIntN(24, wBig(s0[1]))) : null;
      const liq = big(res(rs[4 * i + 1]));
      const native = lc(L.pairToken || ZERO) === ZERO;
      const memeIs0 = lw.length ? wBig(lw[1]) === 1n : !native && BigInt(lc(L.token)) < BigInt(lc(L.pairToken));
      let priceEth = null, ethInPool = null;
      if (sqrtX > 0n && native) {
        const sp = Number(sqrtX) / 2 ** 96;               // sqrt(tokens per ETH)
        priceEth = 1 / (sp * sp);
        const up = L.startTick != null ? L.startTick : 202000; // the launch position runs from the opening tick down (pool ticks are mirrored on native launches)
        const sU = sqrtAt(up);
        ethInPool = sp < sU ? (Number(liq) * (sU - sp) / (sp * sU)) / 1e18 : 0;
      }
      return { priceEth, ethInPool, tick, liquidity: liq, registered: lw.length ? wBig(lw[0]) === 1n : false, memecoinIsCurrency0: memeIs0,
        creator: lw.length ? wAddr(lw[4]) : null, buybackRecipient: lw.length ? wAddr(lw[5]) : null, creatorTaxBps: lw.length ? Number(wBig(lw[6])) : 0,
        protocolFeeShareBps: lw.length ? Number(wBig(lw[7])) : 0, buybackBurnBps: lw.length ? Number(wBig(lw[8])) : 0, hookFeeBps: lw.length ? Number(wBig(lw[9])) : 100,
        buybackEnabled: lw.length ? wBig(lw[11]) === 1n : false, buybackVestingSeconds: lw.length ? Number(wBig(lw[12])) : 0, snipeNowBps: Number(big(res(rs[4 * i + 3]))) };
    });
  }
  // token transfers tell who bought (PoolManager/hook -> wallet) and who sold (wallet -> PoolManager) on a V3 pool
  function addTransferLog(L, l) {
    const s = L.stats; const from = tAddr(l.topics[1]), to = tAddr(l.topics[2]); const amt = wBig(words(l.data)[0]);
    const b = parseInt(l.blockNumber, 16); s.lastBlock = Math.max(s.lastBlock, b);
    if ((from === lc(C.POOL_MANAGER) || from === lc(C.HOOK3)) && !V3_SYS.has(to)) {
      s.buys++; s.buyers.add(to); s.bought.set(to, (s.bought.get(to) || 0n) + amt);
      if (L.tx && l.transactionHash === L.tx) { s.openBuyTok = (s.openBuyTok || 0n) + amt; s.openBuyBy = to; }
      // snipers: buys in the snipe-tax window other than the creator's opening buy
      else if ((b - L.block) * BLOCK_SEC <= C.OPEN_SECONDS) { s.openTok += amt; s.openWallets.add(to); if (b === L.block) s.sameBlockWallets.add(to); }
    } else if (to === lc(C.POOL_MANAGER) && !V3_SYS.has(from)) {
      s.sells++; s.sellers.add(from); s.sold.set(from, (s.sold.get(from) || 0n) + amt);
    }
  }
  async function v3Flow(L, head, cap) {
    const from = L.flowTo != null ? L.flowTo + 1 : L.block;
    if (from > head) return L;
    const r = await getLogs({ address: L.token, topics: [C.T_TRANSFER] }, from, head, { cap: cap || 6000, concurrency: 3 });
    for (const l of r.logs) addTransferLog(L, l);
    L.flowTo = head; if (r.partial) L.flowPartial = true;
    return L;
  }

  /* ---------------- 24h launch index ---------------- */
  let BLOCK_SEC = 0.1024;
  const IDX = { from: null, to: null, list: [], byCurve: new Map(), byToken: new Map(), byDeployer: new Map(), byPool: new Map(), grads: new Set(), openBuys: new Map(), headTs: null, headBlock: null, busy: null };
  const blockTime = b => (IDX.headTs ? IDX.headTs + (b - IDX.headBlock) * BLOCK_SEC * 1000 : Date.now() - ((IDX.to || b) - b) * BLOCK_SEC * 1000);
  function newStats() { return { ex: new Set(), buys: 0, sells: 0, buyers: new Set(), sellers: new Set(), bought: new Map(), sold: new Map(), openTok: 0n, openWallets: new Set(), sameBlockWallets: new Set(), quoteIn: 0n, quoteOut: 0n, lastBlock: 0 }; }
  function addCurveLog(L, l) {
    const s = L.stats; const t0 = l.topics[0]; const b = parseInt(l.blockNumber, 16);
    if (t0 === C.T_EXEMPT) { s.ex.add(tAddr(l.topics[1])); return; }
    const w = words(l.data); const who = tAddr(l.topics[2]);
    s.lastBlock = Math.max(s.lastBlock, b);
    if (t0 === C.T_BUY) {
      const q = wBig(w[0]), tok = wBig(w[1]);
      s.buys++; s.buyers.add(who); s.quoteIn += q; s.bought.set(who, (s.bought.get(who) || 0n) + tok);
      if ((b - L.block) * BLOCK_SEC <= C.OPEN_SECONDS) { s.openTok += tok; s.openWallets.add(who); if (b === L.block) s.sameBlockWallets.add(who); }
    } else if (t0 === C.T_SELL) {
      const tok = wBig(w[0]), q = wBig(w[1]);
      s.sells++; s.sellers.add(who); s.quoteOut += q; s.sold.set(who, (s.sold.get(who) || 0n) + tok);
    }
  }
  async function anchor(head) { // block -> time without a full index sync
    try { const bk = await rpc('eth_getBlockByNumber', ['0x' + head.toString(16), false]); IDX.headTs = Number(bk.timestamp) * 1000; IDX.headBlock = head; } catch (e) {}
  }
  function syncIndex(hours) {
    if (IDX.busy) return IDX.busy;
    IDX.busy = syncRun(hours || 24).finally(() => { IDX.busy = null; });
    return IDX.busy;
  }
  async function syncRun(hours) {
    const head = Number(await rpc('eth_blockNumber', []));
    if (!IDX.headTs) {
      try {
        const [b1, b0] = await Promise.all([rpc('eth_getBlockByNumber', ['0x' + head.toString(16), false]), rpc('eth_getBlockByNumber', ['0x' + (head - 200000).toString(16), false])]);
        const dt = (Number(b1.timestamp) - Number(b0.timestamp)) / 200000; if (dt > 0.02 && dt < 3) BLOCK_SEC = dt;
        IDX.headTs = Number(b1.timestamp) * 1000; IDX.headBlock = head;
      } catch (e) { /* keep default */ }
    }
    const span = Math.round((hours * 3600) / BLOCK_SEC);
    const from = IDX.to == null ? Math.max(0, head - span) : IDX.to + 1;
    if (from > head) return head;
    const [lr, gr, l3, ob] = await Promise.all([
      getLogs({ address: C.FACTORY, topics: [C.T_LAUNCH] }, from, head),
      getLogs({ address: C.FACTORY, topics: [C.T_GRAD] }, from, head),
      getLogs({ address: C.FACTORY3, topics: [C.T_LAUNCH3] }, from, head),
      getLogs({ address: C.HOOK3, topics: [C.T_OPENBUY3] }, from, head)
    ]);
    for (const l of l3.logs) {
      const token = tAddr(l.topics[1]); if (IDX.byToken.has(token)) continue;
      const w = words(l.data);
      const L = { v3: true, token, curve: null, deployer: tAddr(l.topics[2]), pairToken: tAddr(l.topics[3]), configId: Number(wBig(w[0])), positionId: wBig(w[1]),
        startTick: Number(BigInt.asIntN(24, wBig(w[2]))), threshold: 0n, block: parseInt(l.blockNumber, 16), tx: l.transactionHash, stats: newStats() };
      L.poolId = v3PoolId(token, L.pairToken);
      IDX.list.push(L); IDX.byToken.set(token, L); IDX.byPool.set(L.poolId, L);
      if (!IDX.byDeployer.has(L.deployer)) IDX.byDeployer.set(L.deployer, []);
      IDX.byDeployer.get(L.deployer).push(token);
    }
    // creator opening buys on V3 (the hook swaps for the creator inside the launch transaction: no snipe tax, no fee)
    for (const l of ob.logs) { const w = words(l.data); IDX.openBuys.set(lc(l.topics[1]), { creator: tAddr(l.topics[2]), quoteIn: wBig(w[0]), tokens: wBig(w[1]) }); }
    for (const l of lr.logs) {
      const token = tAddr(l.topics[1]); if (IDX.byToken.has(token)) continue;
      const w = words(l.data);
      const L = { token, curve: tAddr(l.topics[2]), deployer: tAddr(l.topics[3]), pairToken: wAddr(w[0] || pad(ZERO)), configId: Number(wBig(w[1])),
        threshold: wBig(w[2]), block: parseInt(l.blockNumber, 16), tx: l.transactionHash, stats: newStats() };
      IDX.list.push(L); IDX.byToken.set(token, L); IDX.byCurve.set(L.curve, L);
      if (!IDX.byDeployer.has(L.deployer)) IDX.byDeployer.set(L.deployer, []);
      IDX.byDeployer.get(L.deployer).push(token);
    }
    for (const l of gr.logs) IDX.grads.add(tAddr(l.topics[1]));
    // curve events for every indexed launch: topic-only queries (30k-block chunks) cover all curves at once
    const cr = await getLogs({ topics: [[C.T_EXEMPT, C.T_BUY, C.T_SELL]] }, from, head, { concurrency: 4 });
    for (const l of cr.logs) { const L = IDX.byCurve.get(lc(l.address)); if (L) addCurveLog(L, l); }
    if (IDX.from == null) IDX.from = from;
    IDX.to = head;
    // re-anchor the clock to the newest block we saw
    try { const b = await rpc('eth_getBlockByNumber', ['0x' + head.toString(16), false]); IDX.headTs = Number(b.timestamp) * 1000; IDX.headBlock = head; } catch (e) {}
    IDX.partial = lr.partial || cr.partial || l3.partial;
    return head;
  }

  /* insider metrics from the curve's own events (index entry or a full scan) */
  function insiderMetrics(L, feeRecipient) {
    const s = L.stats; const dep = lc(L.deployer), fr = lc(feeRecipient || L.deployer);
    const exempt = [...s.ex];
    const extra = exempt.filter(a => a !== dep && a !== fr);
    const insiders = new Set([dep, fr].concat(exempt));
    let insB = 0n, insS = 0n, exB = 0n;
    for (const a of insiders) { insB += s.bought.get(a) || 0n; insS += s.sold.get(a) || 0n; }
    for (const a of extra) exB += s.bought.get(a) || 0n;
    const depB = s.bought.get(dep) || 0n, depS = s.sold.get(dep) || 0n;
    return {
      exemptCount: exempt.length, extraExempt: extra.length, extraList: extra,
      insiderBoughtPct: pctOf(insB, C.SUPPLY), insiderSoldOfBuyPct: insB > 0n ? Math.min(100, pctOf(insS, insB)) : 0, extraBoughtPct: pctOf(exB, C.SUPPLY),
      devBoughtPct: pctOf(depB, C.SUPPLY), devSoldOfBuyPct: depB > 0n ? Math.min(100, pctOf(depS, depB)) : 0,
      openPct: pctOf(s.openTok, C.SUPPLY), openWallets: s.openWallets.size, sameBlockWallets: s.sameBlockWallets.size,
      buys: s.buys, sells: s.sells, buyers: s.buyers.size, sellers: s.sellers.size, quoteInEth: eth(s.quoteIn), quoteOutEth: eth(s.quoteOut)
    };
  }

  /* V3: no exemption list exists. Insiders are the creator, the fee wallet and anyone who bought in the launch block itself (bundled with the launch). */
  function v3Metrics(L, feeRecipient) {
    const s = L.stats; const dep = lc(L.deployer), fr = lc(feeRecipient || L.deployer);
    const ob = L.poolId ? IDX.openBuys.get(L.poolId) : null;
    const openBuyTok = s.openBuyTok || (ob ? ob.tokens : 0n);
    const insiders = new Set([dep, fr].concat([...s.sameBlockWallets]));
    let insB = 0n, insS = 0n; for (const a of insiders) { insB += s.bought.get(a) || 0n; insS += s.sold.get(a) || 0n; }
    let depB = s.bought.get(dep) || 0n; if (depB < openBuyTok && (!s.openBuyBy || s.openBuyBy === dep)) depB = openBuyTok;
    const depS = s.sold.get(dep) || 0n;
    if (insB < depB) insB = depB;
    return {
      v3: true, exemptCount: 0, extraExempt: 0, extraList: [],
      openBuyPct: pctOf(openBuyTok, C.SUPPLY), openBuyEth: ob ? eth(ob.quoteIn) : null,
      insiderBoughtPct: pctOf(insB, C.SUPPLY), insiderSoldOfBuyPct: insB > 0n ? Math.min(100, pctOf(insS, insB)) : 0, extraBoughtPct: 0,
      devBoughtPct: pctOf(depB, C.SUPPLY), devSoldOfBuyPct: depB > 0n ? Math.min(100, pctOf(depS, depB)) : 0,
      openPct: pctOf(s.openTok, C.SUPPLY), openWallets: s.openWallets.size, sameBlockWallets: s.sameBlockWallets.size,
      buys: s.buys, sells: s.sells, buyers: s.buyers.size, sellers: s.sellers.size, quoteInEth: null, quoteOutEth: null, flowKnown: L.flowTo != null
    };
  }
  const metricsOf = (L, fr) => (L.v3 ? v3Metrics(L, fr) : insiderMetrics(L, fr));

  /* ---------------- quick score (radar rows) ---------------- */
  function quickScore(x) {
    const f = []; const add = (sev, key, text, pts) => f.push({ sev, key, text, pts });
    if (x.extraExempt >= 10) add('high', 'exempt', `Creator let ${x.extraExempt} extra wallets skip the snipe tax`, 25);
    else if (x.extraExempt >= 3) add('med', 'exempt', `${x.extraExempt} extra wallets skip the snipe tax`, 12);
    else if (x.extraExempt >= 1) add('low', 'exempt', `${x.extraExempt} extra wallet${x.extraExempt > 1 ? 's skip' : ' skips'} the snipe tax`, 4);
    const insWho = x.v3 ? 'Creator and launch-block wallets' : 'Creator and exempt wallets';
    if (x.insiderBoughtPct >= 40) add('high', 'insiders', `${insWho} bought ${x.insiderBoughtPct.toFixed(0)}% of supply`, 35);
    else if (x.insiderBoughtPct >= 20) add('med', 'insiders', `${insWho} bought ${x.insiderBoughtPct.toFixed(0)}% of supply`, 18);
    else if (x.insiderBoughtPct >= 10) add('low', 'insiders', `Insiders bought ${x.insiderBoughtPct.toFixed(0)}% of supply`, 6);
    if (x.openPct >= 30 && x.openWallets >= 3) add('high', 'bundle', `${x.openPct.toFixed(0)}% of supply bought by ${x.openWallets} wallets in the first ${C.OPEN_SECONDS} s`, 20);
    else if (x.openPct >= 15 && x.openWallets >= 2) add('med', 'bundle', `${x.openPct.toFixed(0)}% bought in the first ${C.OPEN_SECONDS} s`, 10);
    if (x.devBoughtPct >= 0.5 && x.devSoldOfBuyPct >= 90) add('high', 'dumped', `Creator sold ${Math.round(x.devSoldOfBuyPct)}% of their buy`, 30);
    else if (x.devBoughtPct >= 0.5 && x.devSoldOfBuyPct >= 40) add('med', 'selling', `Creator sold ${Math.round(x.devSoldOfBuyPct)}% of their buy`, 12);
    if (x.v3) {
      if (x.openBuyPct >= 25) add('high', 'openbuy', `Creator took ${x.openBuyPct.toFixed(0)}% of supply in the tax-free opening buy`, 25);
      else if (x.openBuyPct >= 10) add('med', 'openbuy', `Creator took ${x.openBuyPct.toFixed(0)}% in the tax-free opening buy`, 12);
      if (x.sameBlockWallets >= 2) add('high', 'sameblock', `${x.sameBlockWallets} wallets bought in the launch block itself`, 18);
    } else if (x.devBoughtPct >= 15) add('med', 'devbag', `Creator bought ${x.devBoughtPct.toFixed(0)}% of supply`, 10);
    const nL = x.creatorLaunches || 0;
    if (nL >= 10) add('high', 'serial', `Serial launcher: ${nL} tokens from this wallet in 24h`, 20);
    else if (nL >= 3) add('med', 'serial', `${nL} tokens from this wallet in 24h`, 8);
    if (x.creatorTaxBps >= 500) add('med', 'tax', `${(x.creatorTaxBps / 100).toFixed(1)}% creator tax on every trade`, 10);
    else if (x.creatorTaxBps >= 300) add('low', 'tax', `${(x.creatorTaxBps / 100).toFixed(1)}% creator tax on every trade`, 4);
    if (x.ageMin > 30 && x.buyers <= 1 && (!x.v3 || x.flowKnown)) add('low', 'dead', 'No buyers besides the creator', 6);
    if (x.v3) add('good', 'locked', 'Pons V3: liquidity locked in a Uniswap v4 pool from the first block', 0);
    else if (x.graduated) add('good', 'grad', 'Graduated to a locked Uniswap v4 pool', 0);
    let s = 100 - f.reduce((a, b) => a + b.pts, 0);
    if (f.some(g => g.key === 'insiders' && g.sev === 'high')) s = Math.min(s, 40);
    if (f.some(g => g.key === 'dumped')) s = Math.min(s, 44);
    if (f.some(g => g.key === 'exempt' && g.sev === 'high')) s = Math.min(s, 50);
    else if (f.some(g => g.key === 'exempt' && g.sev === 'med')) s = Math.min(s, 70);
    if (f.some(g => g.key === 'bundle' && g.sev === 'high')) s = Math.min(s, 55);
    if (f.some(g => g.key === 'openbuy' && g.sev === 'high')) s = Math.min(s, 50);
    if (f.some(g => g.key === 'sameblock')) s = Math.min(s, 55);
    if (f.some(g => g.key === 'serial' && g.sev === 'high')) s = Math.min(s, 60);
    if (x.ageMin != null && x.ageMin < 10 && !f.some(g => g.sev === 'high')) { add('low', 'new', 'Launched minutes ago: buyers are still arriving', 0); s = Math.min(s, 89); }
    s = Math.max(0, Math.min(100, Math.round(s)));
    return { score: s, verdict: s >= 75 ? 'LOW RISK' : s >= 45 ? 'ELEVATED RISK' : 'HIGH RISK', flags: f.sort((a, b) => b.pts - a.pts) };
  }

  /* ---------------- radar ---------------- */
  const SYM = new Map();
  async function names(tokens) {
    const need = tokens.filter(t => !SYM.has(t));
    if (need.length) {
      const rs = await rpcBatch(need.flatMap(t => [ec(t, '0x95d89b41'), ec(t, '0x06fdde03')]));
      need.forEach((t, i) => SYM.set(t, { symbol: decStr(res(rs[2 * i])) || '?', name: decStr(res(rs[2 * i + 1])) || '' }));
    }
    return tokens.map(t => SYM.get(t));
  }
  async function liveState(items) {
    const v3i = items.map((L, i) => (L.v3 ? i : -1)).filter(i => i >= 0);
    const v2i = items.map((L, i) => (L.v3 ? -1 : i)).filter(i => i >= 0);
    const out = new Array(items.length);
    if (v3i.length) { const st = await v3State(v3i.map(i => items[i])); v3i.forEach((i, k) => { out[i] = Object.assign(st[k], { graduated: false, realQuote: 0n }); }); }
    if (v2i.length) { const st = await liveStateV2(v2i.map(i => items[i])); v2i.forEach((i, k) => { out[i] = st[k]; }); }
    return out;
  }
  // load buyers/sellers for V3 launches (token transfers since launch), a few at a time
  async function v3Flows(list, head, cap) {
    const todo = list.filter(L => L.v3); let i = 0;
    await Promise.all([0, 1, 2, 3].map(async () => { while (i < todo.length) { const L = todo[i++]; try { await v3Flow(L, head, cap); } catch (e) { if (e.busy) throw e; } } }));
  }
  async function liveStateV2(items) {
    const rs = await rpcBatch(items.flatMap(L => [ec(L.curve, '0x0902f1ac'), ec(L.curve, '0x4f1f58fd'), ec(L.curve, '0xc1bb8901'), ec(L.curve, '0xe7c2b772'), ec(L.curve, '0xd7e1ef39' + pad(SIM))]));
    return items.map((L, i) => {
      const rw = words(res(rs[5 * i]) || ''); const qr = wBig(rw[0]), tr = wBig(rw[1]);
      return { priceEth: tr > 0n ? Number(qr) / Number(tr) : null, realQuote: big(res(rs[5 * i + 1])), creatorTaxBps: Number(big(res(rs[5 * i + 2]))), graduated: big(res(rs[5 * i + 3])) === 1n, snipeNowBps: Number(big(res(rs[5 * i + 4]))) };
    });
  }
  function radarItem(L, nm, st, usd) {
    const ageMin = (Date.now() - blockTime(L.block)) / 60000;
    const m = metricsOf(L);
    const graduated = !L.v3 && (IDX.grads.has(L.token) || (st && st.graduated));
    const x = Object.assign({}, m, { token: L.token, curve: L.curve, creator: L.deployer, symbol: nm ? nm.symbol : '?', name: nm ? nm.name : '', block: L.block, tx: L.tx,
      launchedAt: blockTime(L.block), ageMin, native: lc(L.pairToken) === ZERO, pairToken: L.pairToken, creatorLaunches: (IDX.byDeployer.get(L.deployer) || []).length,
      creatorTaxBps: st ? st.creatorTaxBps : 0, graduated, snipeNowPct: st ? st.snipeNowBps / 100 : 0,
      progressPct: !L.v3 && st && L.threshold > 0n ? Math.min(100, pctOf(st.realQuote, L.threshold)) : null,
      priceEth: st ? st.priceEth : null, v3: !!L.v3, version: L.v3 ? 3 : 2, ethInPool: L.v3 && st ? st.ethInPool : null });
    x.mcapUsd = x.priceEth && usd && x.native ? x.priceEth * 1e9 * usd : null;
    return Object.assign(x, quickScore(x));
  }
  async function radar(opt) {
    opt = opt || {};
    const head = await syncIndex(24);
    let list = IDX.list.slice().sort((a, b) => b.block - a.block);
    if (opt.sinceBlock) list = list.filter(L => L.block > opt.sinceBlock);
    list = list.slice(0, opt.limit || 40);
    const usd = await ethUsd().catch(() => null);
    await v3Flows(list, head, 3000);
    const nms = await names(list.map(L => L.token));
    const sts = await liveState(list);
    const items = list.map((L, i) => radarItem(L, nms[i], sts[i], usd));
    const busiest = [...IDX.byDeployer.entries()].map(([creator, t]) => ({ creator, launches: t.length })).filter(x => x.launches >= 2).sort((a, b) => b.launches - a.launches).slice(0, 10);
    return { head, items, windowLaunches: IDX.list.length, windowHours: 24, busiest, ethUsd: usd };
  }
  async function radarEnrich(tokens) {
    await syncIndex(24);
    const list = tokens.map(t => IDX.byToken.get(lc(t))).filter(Boolean);
    const usd = await ethUsd().catch(() => null);
    await v3Flows(list, IDX.to, 3000);
    const [nms, sts] = await Promise.all([names(list.map(L => L.token)), liveState(list)]);
    return list.map((L, i) => radarItem(L, nms[i], sts[i], usd));
  }
  async function pulse() {
    const head = await syncIndex(24);
    const cut = head - Math.round(86400 / BLOCK_SEC);
    const live = IDX.list.filter(L => L.block >= cut);
    const v2 = live.filter(L => !L.v3), v3 = live.filter(L => L.v3);
    let extra = 0, extra10 = 0, ins40 = 0, dumped2 = 0, traded = 0, creators = new Set(), serial = 0;
    for (const L of v2) {
      const m = insiderMetrics(L);
      if (m.extraExempt >= 1) extra++; if (m.extraExempt >= 10) extra10++;
      if (m.insiderBoughtPct >= 40) ins40++;
      if (m.devBoughtPct >= 0.5 && m.devSoldOfBuyPct >= 90) dumped2++;
      if (m.buyers > 1) traded++;
    }
    for (const L of live) { creators.add(L.deployer); if ((IDX.byDeployer.get(L.deployer) || []).length >= 3) serial++; }
    // V3: the creator's tax-free opening buy, and whether the creator still holds it (balance read for every V3 launch with a buy of 0.5%+)
    let open10 = 0, open25 = 0, withOpen = 0, dumped3 = 0;
    const chk = [];
    for (const L of v3) {
      const ob = IDX.openBuys.get(L.poolId); if (!ob) continue;
      const pct = pctOf(ob.tokens, C.SUPPLY);
      if (pct >= 0.5) { withOpen++; chk.push({ L, ob }); }
      if (pct >= 10) open10++; if (pct >= 25) open25++;
    }
    // a sample of the newest 120 launches older than 15 minutes keeps this to a few requests; the share is applied to every V3 launch with an opening buy
    const old = head - Math.round(900 / BLOCK_SEC);
    const sample = chk.filter(x => x.L.block < old).sort((p, q) => q.L.block - p.L.block).slice(0, 120);
    let sampled = 0, sampleDumped = 0;
    if (sample.length) {
      const bs = await rpcBatch(sample.map(x => ec(x.L.token, '0x70a08231' + pad(x.ob.creator))), 40);
      sample.forEach((x, i) => { const r = res(bs[i]); if (r == null) return; sampled++; if (big(r) * 10n < x.ob.tokens) sampleDumped++; });
      if (sampled) dumped3 = Math.round((sampleDumped / sampled) * withOpen);
    }
    const n = live.length || 1, n2 = v2.length || 1, n3 = v3.length || 1;
    const grads = [...IDX.grads].length;
    const dumped = dumped2 + dumped3;
    return { head, launches24h: live.length, v2Launches: v2.length, v3Launches: v3.length, perHour: Math.round(live.length / 24), creators24h: creators.size, graduated24h: grads,
      extraExemptLaunches: extra, extraExemptPct: Math.round((extra / n2) * 100), heavyExemptLaunches: extra10, insiderHeavyLaunches: ins40, insiderHeavyPct: Math.round((ins40 / n2) * 100),
      v3OpenBuyLaunches: withOpen, v3OpenBig: open10, v3OpenBigPct: Math.round((open10 / n3) * 100), v3OpenHuge: open25,
      devDumped: dumped, devDumpedPct: Math.round((dumped / n) * 100), devDumpedV2: dumped2, devDumpedV3: dumped3, devDumpedV3Pct: sampled ? Math.round((sampleDumped / sampled) * 100) : 0, v3DumpSample: sampled,
      tradedLaunches: traded, serialLaunches: serial, partial: !!IDX.partial };
  }

  /* ---------------- full scan ---------------- */
  const SYSTEM = new Set([ZERO, DEAD, C.POOL_MANAGER, C.LOCKER, C.BUYBACK_VAULT, C.FEE_ESCROW, C.HOOK, C.FACTORY, C.LAUNCH_ROUTER, C.GRAD_EXECUTOR, C.POSITION_MANAGER,
    C.FACTORY3, C.HOOK3, C.DEPLOYER3, C.EXECUTOR3, C.ESCROW3, C.LOCKER3, C.VAULT3].map(lc));
  async function scan(caIn, opt) {
    opt = opt || {};
    const log = (m, cls) => { try { opt.onLog && opt.onLog(m, cls); } catch (e) {} };
    const ca = lc((caIn || '').trim());
    if (!isAddr(ca)) throw new Error('Not a valid Robinhood Chain address (0x… 40 hex characters).');
    const flags = []; const notes = [];
    const flag = (sev, key, text, pts) => flags.push({ sev, key, text, pts: pts || 0 });
    log('RPC: reading the contract at ' + short(ca));
    const [code, lt] = await Promise.all([rpc('eth_getCode', [ca, 'latest']), launchInfo(ca)]);
    if (!code || code === '0x') { const e = new Error('This address is a wallet, not a token contract. Use Wallet check to inspect a wallet.'); e.wallet = true; throw e; }
    const codeHash = keccak256(code);
    const basics = await rpcBatch([ec(ca, '0x06fdde03'), ec(ca, '0x95d89b41'), ec(ca, '0x313ce567'), ec(ca, '0x18160ddd'), ec(ca, '0x536dac9b'), ec(ca, '0x7165485d')]);
    const backFactory = res(basics[4]) ? wAddr(words(res(basics[4]))[0] || '') : null, backCurve = res(basics[5]) ? wAddr(words(res(basics[5]))[0] || '') : null;
    // every Pons V2 token is deployed by the factory with the same code (only its own addresses are baked in) and points back to the factory and its curve
    const token = { address: ca, name: decStr(res(basics[0])), symbol: decStr(res(basics[1])), decimals: Number(big(res(basics[2]))) || 18, supply: big(res(basics[3])), codeHash, codeSize: (code.length - 2) / 2,
      template: !!lt && (code.length - 2) / 2 === C.TEMPLATE_SIZE && (lt.v3 ? backFactory === C.FACTORY3 && backCurve === C.FACTORY3 : backFactory === C.FACTORY && backCurve === lc(lt.curve)), logo: '', description: '', socials: '' };
    if (!res(basics[3])) flag('high', 'not_erc20', 'Does not answer totalSupply(): not a standard token', 40);
    const usdP = ethUsd().catch(() => null);
    const report = { kind: lt ? 'pons' : 'token', version: VERSION, chain: 'robinhood', token, market: {}, pons: null, holders: null, sim: { ran: false }, security: null, flags, notes, copycats: [] };

    if (lt && lt.v3) {
      log('Pons V3: launch found in the V3 factory · trades in its own Uniswap v4 pool, locked from the first block', 'ok');
      if (!token.template) flag('high', 'template', 'Registered by the Pons V3 factory but its code differs from the Pons token template', 40);
      try {
        const info = await call(ca, '0xabb1dc44');
        token.logo = strAt(info, 1); token.description = strAt(info, 2); token.socials = strAt(info, 3);
      } catch (e) { if (e.busy) throw e; }
      const head = Number(await rpc('eth_blockNumber', []));
      if (!IDX.headTs) await anchor(head);
      const launchLog = await launchLogOf(ca, head, true);
      const lw = launchLog ? words(launchLog.data) : [];
      const launchBlock = launchLog ? parseInt(launchLog.blockNumber, 16) : Math.max(C.V3_START_BLOCK, head - Math.round((Date.now() / 1000 - (lt.launchedAtSec || 0)) / BLOCK_SEC) - 50);
      const L = { v3: true, token: ca, curve: null, deployer: lc(lt.deployer), pairToken: lc(lt.pairToken), block: launchBlock, tx: launchLog ? launchLog.transactionHash : null,
        startTick: lw.length > 2 ? Number(BigInt.asIntN(24, wBig(lw[2]))) : null, stats: newStats() };
      L.poolId = v3PoolId(ca, L.pairToken);
      log('RPC: reading the pool, the hook settings and every buy and sell since launch');
      const [stArr, hl] = await Promise.all([v3State([L]), getLogs({ address: C.HOOK3, topics: [[C.T_OPENBUY3, C.T_SNIPESTART3], L.poolId] }, launchBlock, Math.min(head, launchBlock + 60), {})]);
      const st = stArr[0];
      let snipeStartBps = 9900, snipeSeconds = 3;
      for (const l of hl.logs) {
        const ww = words(l.data);
        if (l.topics[0] === C.T_OPENBUY3) IDX.openBuys.set(L.poolId, { creator: tAddr(l.topics[2]), quoteIn: wBig(ww[0]), tokens: wBig(ww[1]) });
        else { snipeStartBps = Number(wBig(ww[0])); snipeSeconds = Number(wBig(ww[1])); }
      }
      await v3Flow(L, head, 40000);
      if (L.flowPartial) notes.push('This token has more transfers than OMEN reads in one scan; trade counts are a lower bound.');
      const fr = lc(lt.feeRecipient);
      const m = v3Metrics(L, fr);
      const s = L.stats;
      const early = [...s.openWallets].filter(a => a !== L.deployer).sort((a, b) => Number((s.bought.get(b) || 0n) - (s.bought.get(a) || 0n))).slice(0, 12);
      const watch = [...new Set([L.deployer, fr].concat([...s.sameBlockWallets], early))].slice(0, 40);
      const bal = await rpcBatch(watch.map(a => ec(ca, '0x70a08231' + pad(a))));
      const holds = new Map(watch.map((a, i) => [a, big(res(bal[i]))]));
      const insSet = new Set([L.deployer, fr].concat([...s.sameBlockWallets]));
      let insHold = 0n; for (const a of insSet) insHold += holds.get(a) || 0n;
      const role = a => (a === L.deployer ? 'creator' : a === fr ? 'fee wallet' : s.sameBlockWallets.has(a) ? 'launch block' : 'first 3 s');
      const rows = watch.filter(a => a === L.deployer || (s.bought.get(a) || 0n) > 0n).map(a => ({ address: a, role: role(a), boughtPct: pctOf(s.bought.get(a) || 0n, C.SUPPLY), soldPct: pctOf(s.sold.get(a) || 0n, C.SUPPLY), holdsPct: pctOf(holds.get(a) || 0n, C.SUPPLY) }));
      if (!rows.some(x => x.role === 'creator')) rows.unshift({ address: L.deployer, role: 'creator', boughtPct: m.devBoughtPct, soldPct: pctOf(s.sold.get(L.deployer) || 0n, C.SUPPLY), holdsPct: pctOf(holds.get(L.deployer) || 0n, C.SUPPLY) });
      rows.sort((a, b) => (a.role === 'creator' ? -1 : b.role === 'creator' ? 1 : b.boughtPct - a.boughtPct));
      let creatorLaunches = null, creatorRecent = [], creator24h = null;
      try { const cls = await launchesBy(L.deployer, head); creatorLaunches = cls.length; creatorRecent = cls.slice(-12).reverse(); creator24h = cls.filter(x => x.block >= head - Math.round(86400 / BLOCK_SEC)).length; } catch (e) { if (e.busy) throw e; }
      const usd = await usdP;
      const native = L.pairToken === ZERO;
      const launchedAt = lt.launchedAtSec ? lt.launchedAtSec * 1000 : blockTime(launchBlock);
      report.pons = {
        version: 3, v3: true, curve: null, deployer: L.deployer, feeRecipient: fr, pairToken: L.pairToken, native, poolId: L.poolId,
        threshold: null, realQuote: st.ethInPool, ethInPool: st.ethInPool, progressPct: null, graduated: false, locked: true, phase: lt.phase,
        feeBps: st.hookFeeBps, creatorTaxBps: st.creatorTaxBps, buybackEnabled: st.buybackEnabled, buybackVestingDays: st.buybackVestingSeconds ? Math.round(st.buybackVestingSeconds / 86400) : 0,
        launchedAt, launchBlock, launchTx: L.tx,
        snipe: { startBps: snipeStartBps, seconds: snipeSeconds, nowBps: st.snipeNowBps, taxPaidEth: null },
        exempt: rows, extraExempt: 0, openBuy: { pct: m.openBuyPct, eth: m.openBuyEth },
        insiders: { boughtPct: m.insiderBoughtPct, extraBoughtPct: 0, soldOfBuyPct: m.insiderSoldOfBuyPct, holdsPct: pctOf(insHold, C.SUPPLY) },
        open: { pct: m.openPct, wallets: m.openWallets, sameBlockWallets: m.sameBlockWallets },
        creator: { address: L.deployer, boughtPct: m.devBoughtPct, soldOfBuyPct: m.devSoldOfBuyPct, holdsPct: pctOf(holds.get(L.deployer) || 0n, C.SUPPLY), launches: creatorLaunches, launches24h: creator24h, recent: creatorRecent },
        trades: { buys: m.buys, sells: m.sells, buyers: m.buyers, sellers: m.sellers, inEth: null, outEth: null }
      };
      log(`Pons V3: creator opening buy ${m.openBuyPct.toFixed(1)}% of supply (tax-free), ${m.openWallets} wallet${m.openWallets === 1 ? '' : 's'} bought ${m.openPct.toFixed(1)}% in the first ${C.OPEN_SECONDS} s, ${m.sameBlockWallets} in the launch block`, m.openBuyPct >= 10 || m.sameBlockWallets >= 2 || m.openPct >= 30 ? 'warn' : 'ok');
      // market: price and ETH in the pool from the pool itself; volume from DexScreener when it lists the pool
      const pairs = await dexPairs(ca).catch(() => []);
      const best = pairs[0];
      const priceUsd = st.priceEth && usd && native ? st.priceEth * usd : (best ? Number(best.priceUsd) || null : null);
      report.market = {
        source: 'pool', priceEth: st.priceEth, priceUsd, mcapUsd: priceUsd ? priceUsd * 1e9 : null,
        liquidityEth: st.ethInPool, liquidityUsd: st.ethInPool != null && usd && native ? st.ethInPool * usd : (best && best.liquidity ? best.liquidity.usd : null),
        volume24hUsd: best && best.volume ? best.volume.h24 : null, change24h: best && best.priceChange ? best.priceChange.h24 : null,
        txns: best ? best.txns : null, pairUrl: best ? best.url : null, pairAddress: best ? best.pairAddress : null, ethUsd: usd, pairs
      };
      if (native) {
        try {
          const amt = 10n ** 16n;
          const Lq = { token: ca, v3: true, hook: C.HOOK3, pairToken: L.pairToken };
          const got = await quoteBuy(Lq, amt);
          // the quoter cannot see the simulated buy, so test-sell a slice the pool can pay out today and scale it
          let sellAmt = got, untested = false;
          if (st.priceEth && st.ethInPool != null) {
            const maxTok = BigInt(Math.floor((st.ethInPool * 0.4) / st.priceEth)) * 10n ** 18n;
            if (maxTok < sellAmt) sellAmt = maxTok;
          }
          let back = 0n, sellOk = false;
          if (sellAmt >= 10n ** 18n) { back = await quoteSell(Lq, sellAmt); sellOk = back > 0n; } else untested = true;
          const backFull = sellOk ? (back * got) / sellAmt : 0n;
          const loss = sellOk ? Math.max(0, 100 - Number((backFull * 10000n) / amt) / 100) : null;
          report.sim = { ran: true, venue: 'Uniswap v4 pool', inEth: 0.01, tokens: Number(got) / 1e18, backEth: eth(backFull), buyOk: got > 0n, sellOk, sellUntested: untested, roundTripLossPct: loss };
          log(untested ? 'Simulation: buy works; the pool holds almost no ETH, so a sell cannot be tested' : `Simulation: buy 0.01 ETH → sell back in the pool: ${sellOk ? 'sell works, round trip costs ' + loss.toFixed(1) + '%' : 'SELL FAILED'}`, sellOk || untested ? 'ok' : 'bad');
        } catch (e) { if (e.busy) throw e; report.sim = { ran: true, buyOk: false, sellOk: false, error: (e.rpc && e.rpc.data) || e.message }; log('Simulation reverted: ' + String(e.message).slice(0, 80), 'warn'); }
      } else notes.push('Priced in a non-ETH pair asset; the buy/sell simulation runs for ETH-quoted launches only.');
    } else if (lt) {
      log('Pons V2: launch found in the factory · curve ' + short(lt.curve), 'ok');
      if (!token.template) flag('high', 'template', 'Registered by the Pons factory but its code differs from the Pons V2 token template', 40);
      // token profile (logo, description, socials)
      try {
        const info = await call(ca, '0xabb1dc44');
        token.logo = strAt(info, 1); token.description = strAt(info, 2); token.socials = strAt(info, 3);
      } catch (e) { if (e.busy) throw e; }
      const st = await curveState(lt.curve);
      const graduated = st.graduated || lt.phase >= 2 || lt.sweptAt > 0;
      // launch event (explorer logs API: any range), then every curve event from the launch on
      const head = Number(await rpc('eth_blockNumber', []));
      const launchLog = await launchLogOf(ca, head);
      const launchBlock = launchLog ? parseInt(launchLog.blockNumber, 16) : Math.max(0, head - Math.round((Date.now() - st.launchedAt) / 1000 / BLOCK_SEC) - 50);
      log('RPC: reading every buy, sell and snipe-tax exemption on the curve');
      const L = { token: ca, curve: lc(lt.curve), deployer: lc(lt.deployer), pairToken: lc(lt.pairToken), threshold: lt.graduationThreshold, block: launchBlock, tx: launchLog ? launchLog.transactionHash : null, stats: newStats() };
      const cl = await getLogs({ address: L.curve, topics: [[C.T_EXEMPT, C.T_BUY, C.T_SELL, C.T_SNIPE]] }, launchBlock, head, { cap: 40000, concurrency: 6 });
      let snipeTaxPaid = 0n;
      for (const l of cl.logs) { if (l.topics[0] === C.T_SNIPE) { snipeTaxPaid += wBig(words(l.data)[0]); continue; } addCurveLog(L, l); }
      if (cl.partial) notes.push('The curve has more trades than OMEN reads in one scan; trade counts are a lower bound.');
      const m = insiderMetrics(L, lt.feeRecipient);
      // current balances of everyone the creator exempted, the creator and the fee wallet
      const watch = [...new Set([L.deployer, lc(lt.feeRecipient)].concat([...L.stats.ex]))].slice(0, 60);
      const bal = await rpcBatch(watch.map(a => ec(ca, '0x70a08231' + pad(a))));
      const holds = new Map(watch.map((a, i) => [a, big(res(bal[i]))]));
      let insHold = 0n; for (const v of holds.values()) insHold += v;
      const exemptRows = [...L.stats.ex].map(a => ({ address: a, role: a === L.deployer ? 'creator' : a === lc(lt.feeRecipient) ? 'fee wallet' : 'exempt', boughtPct: pctOf(L.stats.bought.get(a) || 0n, C.SUPPLY), soldPct: pctOf(L.stats.sold.get(a) || 0n, C.SUPPLY), holdsPct: pctOf(holds.get(a) || 0n, C.SUPPLY) }))
        .sort((a, b) => b.boughtPct - a.boughtPct);
      // creator track record (all-time launches from this wallet)
      let creatorLaunches = null, creatorRecent = [];
      let creator24h = null;
      try { const cls = await launchesBy(L.deployer, head); creatorLaunches = cls.length; creatorRecent = cls.slice(-12).reverse(); creator24h = cls.filter(x => x.block >= head - Math.round(86400 / BLOCK_SEC)).length; } catch (e) { if (e.busy) throw e; }
      const usd = await usdP;
      const priceEth = st.tokenReserve > 0n ? Number(st.quoteReserve) / Number(st.tokenReserve) : null;
      const progressPct = graduated ? 100 : st.threshold > 0n ? Math.min(100, pctOf(st.realQuote, st.threshold)) : null;
      report.pons = {
        curve: L.curve, deployer: L.deployer, feeRecipient: lc(lt.feeRecipient), pairToken: L.pairToken, native: L.pairToken === ZERO, poolId: graduated ? poolIdOf(poolKey(ca, L.pairToken)) : null,
        threshold: eth(st.threshold || lt.graduationThreshold), realQuote: eth(st.realQuote), progressPct, graduated, phase: lt.phase,
        feeBps: st.feeBps, creatorTaxBps: lt.creatorTaxBps || st.creatorTaxBps, buybackEnabled: lt.buybackEnabled,
        launchedAt: st.launchedAt || null, launchBlock, launchTx: L.tx,
        snipe: { startBps: st.snipeStartBps, seconds: st.snipeSeconds, nowBps: st.snipeNowBps, taxPaidEth: eth(snipeTaxPaid) },
        exempt: exemptRows, extraExempt: m.extraExempt,
        insiders: { boughtPct: m.insiderBoughtPct, extraBoughtPct: m.extraBoughtPct, soldOfBuyPct: m.insiderSoldOfBuyPct, holdsPct: pctOf(insHold, C.SUPPLY) },
        open: { pct: m.openPct, wallets: m.openWallets, sameBlockWallets: m.sameBlockWallets },
        creator: { address: L.deployer, boughtPct: m.devBoughtPct, soldOfBuyPct: m.devSoldOfBuyPct, holdsPct: pctOf(holds.get(L.deployer) || 0n, C.SUPPLY), launches: creatorLaunches, launches24h: creator24h, recent: creatorRecent },
        trades: { buys: m.buys, sells: m.sells, buyers: m.buyers, sellers: m.sellers, inEth: m.quoteInEth, outEth: m.quoteOutEth }
      };
      log(`Pons V2: ${m.exemptCount} snipe-tax exemption${m.exemptCount === 1 ? '' : 's'} (${m.extraExempt} beyond the creator), insiders bought ${m.insiderBoughtPct.toFixed(1)}% of supply`, m.extraExempt >= 3 || m.insiderBoughtPct >= 20 ? 'warn' : 'ok');
      // market
      const pairs = graduated ? await dexPairs(ca) : [];
      const best = pairs[0];
      report.market = {
        source: graduated && best ? 'dexscreener' : 'curve', priceEth, priceUsd: priceEth && usd && report.pons.native ? priceEth * usd : (best ? Number(best.priceUsd) : null),
        mcapUsd: null, liquidityUsd: graduated ? (best && best.liquidity ? best.liquidity.usd : null) : (usd && report.pons.native ? eth(st.realQuote) * usd : null),
        liquidityEth: graduated ? null : eth(st.realQuote), volume24hUsd: best && best.volume ? best.volume.h24 : null, change24h: best && best.priceChange ? best.priceChange.h24 : null,
        txns: best ? best.txns : null, pairUrl: best ? best.url : null, pairAddress: best ? best.pairAddress : null, ethUsd: usd, pairs
      };
      if (graduated && best && best.priceUsd) report.market.priceUsd = Number(best.priceUsd);
      report.market.mcapUsd = report.market.priceUsd ? report.market.priceUsd * 1e9 : null;
      // simulation: buy then sell the same tokens through the real contracts
      if (report.pons.native) {
        try {
          const amt = 10n ** 16n; // 0.01 ETH
          const Lq = { token: ca, curve: L.curve, graduated, pairToken: L.pairToken };
          const got = await quoteBuy(Lq, amt);
          // the curve can only pay out ETH it holds: on a curve, test-sell a slice it can cover and scale the result
          let sellAmt = got;
          if (!graduated && priceEth && st.realQuote > 0n) {
            const maxTok = BigInt(Math.floor((eth(st.realQuote) * 0.4 / priceEth))) * 10n ** 18n;
            if (maxTok < sellAmt) sellAmt = maxTok;
          }
          let back = 0n, sellOk = false, untested = false;
          if (!graduated && st.realQuote === 0n) untested = true;
          else if (sellAmt >= 10n ** 18n) { back = await quoteSell(Lq, sellAmt); sellOk = back > 0n; }
          else untested = true;
          const backFull = sellOk ? (back * got) / sellAmt : 0n;
          const loss = sellOk ? Math.max(0, 100 - Number((backFull * 10000n) / amt) / 100) : null;
          report.sim = { ran: true, venue: graduated ? 'Uniswap v4 pool' : 'bonding curve', inEth: 0.01, tokens: Number(got) / 1e18, backEth: eth(backFull), buyOk: got > 0n, sellOk, sellUntested: untested, roundTripLossPct: loss };
          log(untested ? 'Simulation: buy works; the curve holds no ETH yet, so a sell cannot be tested' : `Simulation: buy 0.01 ETH → sell back on the ${report.sim.venue}: ${sellOk ? 'sell works, round trip costs ' + loss.toFixed(1) + '%' : 'SELL FAILED'}`, sellOk || untested ? 'ok' : 'bad');
        } catch (e) { if (e.busy) throw e; report.sim = { ran: true, buyOk: false, sellOk: false, error: (e.rpc && e.rpc.data) || e.message }; log('Simulation reverted: ' + String(e.message).slice(0, 80), 'warn'); }
      } else notes.push('Priced in a non-ETH pair asset; the buy/sell simulation runs for ETH-quoted launches only.');
    } else {
      log('Not a Pons launch: running the general token checks (GoPlus, DexScreener, explorer)');
      const [gp, pairs, bt] = await Promise.all([goplus(ca).catch(() => null), dexPairs(ca).catch(() => []), bsToken(ca).catch(() => null)]);
      report.security = gp ? normalizeGoplus(gp) : null;
      if (bt && bt.icon_url) token.logo = bt.icon_url;
      const best = pairs[0]; const usd = await usdP;
      report.market = best ? { source: 'dexscreener', priceUsd: Number(best.priceUsd) || null, mcapUsd: best.marketCap || best.fdv || null, liquidityUsd: best.liquidity ? best.liquidity.usd : null, volume24hUsd: best.volume ? best.volume.h24 : null,
        change24h: best.priceChange ? best.priceChange.h24 : null, txns: best.txns, pairUrl: best.url, pairAddress: best.pairAddress, ethUsd: usd, pairs, createdAt: best.pairCreatedAt || null } : { source: null, ethUsd: usd, pairs: [] };
      const s = report.security;
      if (s) {
        if (s.honeypot) flag('high', 'honeypot', 'GoPlus: honeypot (selling is blocked)', 100);
        if (s.cannotSellAll) flag('high', 'cannot_sell_all', 'GoPlus: holders cannot sell their full balance', 40);
        if (s.ownerChangeBalance) flag('high', 'owner_balance', 'GoPlus: owner can change balances', 35);
        if (s.hiddenOwner) flag('high', 'hidden_owner', 'GoPlus: hidden owner', 25);
        if (s.mintable) flag('med', 'mint', 'Owner can mint new tokens', 20);
        if (s.proxy) flag('med', 'proxy', 'Upgradeable proxy: the code can change', 15);
        if (s.blacklist) flag('med', 'blacklist', 'Has a blacklist function', 10);
        if (s.pausable) flag('med', 'pause', 'Transfers can be paused', 10);
        const tax = Math.max(s.buyTax || 0, s.sellTax || 0);
        if (tax > 15) flag('high', 'tax', `Tax ${tax.toFixed(1)}% on trades`, 35); else if (tax > 5) flag('med', 'tax', `Tax ${tax.toFixed(1)}% on trades`, 15);
        if (s.open === false) flag('med', 'unverified', 'Source code is not verified', 15);
      } else notes.push('GoPlus has no record for this token yet; only market and holder data were checked.');
      if (!best) flag('med', 'no_pool', 'No DEX pool found on Robinhood Chain', 20);
      else if ((best.liquidity && best.liquidity.usd || 0) < 10000) flag('high', 'liq', `Liquidity ${Math.round(best.liquidity ? best.liquidity.usd : 0).toLocaleString('en-US')} USD`, 30);
      else if ((best.liquidity && best.liquidity.usd || 0) < 50000) flag('med', 'liq', 'Liquidity under 50,000 USD', 15);
    }

    // holders (explorer): pools, curve, locker, burn and Pons system contracts left out
    try {
      const [hs, cnt] = await Promise.all([bsHolders(ca), bsCounters(ca)]);
      if (hs) {
        const sys = new Set(SYSTEM); if (report.pons && report.pons.curve) sys.add(report.pons.curve);
        (report.market.pairs || []).forEach(p => p.pairAddress && sys.add(lc(p.pairAddress)));
        const supply = token.supply > 0n ? token.supply : C.SUPPLY;
        const ins = new Set(report.pons ? [report.pons.deployer, report.pons.feeRecipient].concat(report.pons.exempt.map(x => x.address)) : []);
        const top = hs.filter(h => !sys.has(h.address) && !/pool|pair|vault|locker/i.test(h.name)).slice(0, 10)
          .map(h => ({ address: h.address, pct: pctOf(h.value, supply), contract: h.isContract, label: h.name || '', insider: ins.has(h.address) }));
        const top10 = top.reduce((a, b) => a + b.pct, 0);
        report.holders = { count: cnt && cnt.token_holders_count ? Number(cnt.token_holders_count) : null, top, top10Pct: top10 };
      }
    } catch (e) { if (e.busy) throw e; }

    // copycats among today's launches (same ticker, other creator)
    try {
      if (token.symbol && IDX.list.length) {
        const same = IDX.list.filter(L => L.token !== ca && SYM.has(L.token) && lc(SYM.get(L.token).symbol) === lc(token.symbol));
        report.copycats = same.slice(0, 8).map(L => ({ token: L.token, creator: L.deployer, block: L.block }));
      }
    } catch (e) {}

    if (report.pons) scorePons(report, flag, notes);
    let s = 100 - flags.reduce((a, b) => a + (b.pts || 0), 0);
    const caps = report._caps || []; for (const c of caps) s = Math.min(s, c);
    if (flags.some(f => f.key === 'honeypot')) s = 0;
    if (report.sim.ran && report.sim.buyOk && !report.sim.sellOk && !report.sim.sellUntested) s = 0;
    s = Math.max(0, Math.min(100, Math.round(s)));
    delete report._caps;
    report.score = s;
    report.verdict = s >= 75 ? 'LOW RISK' : s >= 45 ? 'ELEVATED RISK' : 'HIGH RISK';
    flags.sort((a, b) => (b.pts || 0) - (a.pts || 0));
    log(`Verdict: ${report.verdict} (${s}/100)`, s >= 75 ? 'ok' : s >= 45 ? 'warn' : 'bad');
    return report;
  }

  function scorePons(r, flag, notes) {
    const p = r.pons, caps = r._caps = [];
    const ageMin = p.launchedAt ? (Date.now() - p.launchedAt) / 60000 : null;
    if (p.extraExempt >= 10) { flag('high', 'exempt', `Creator let ${p.extraExempt} extra wallets skip the 99% snipe tax`, 25); caps.push(50); }
    else if (p.extraExempt >= 3) { flag('med', 'exempt', `${p.extraExempt} extra wallets were exempted from the snipe tax`, 12); caps.push(70); }
    else if (p.extraExempt >= 1) flag('low', 'exempt', `${p.extraExempt} extra wallet${p.extraExempt > 1 ? 's' : ''} exempted from the snipe tax`, 4);
    if (p.v3) {
      const ob = p.openBuy ? p.openBuy.pct : 0;
      if (ob >= 25) { flag('high', 'openbuy', `Creator took ${ob.toFixed(1)}% of supply in the opening buy, with no snipe tax and no fee`, 25); caps.push(50); }
      else if (ob >= 10) flag('med', 'openbuy', `Creator took ${ob.toFixed(1)}% of supply in the tax-free opening buy`, 12);
      else if (ob >= 5) flag('low', 'openbuy', `Creator opening buy: ${ob.toFixed(1)}% of supply`, 4);
      const sb = p.open.sameBlockWallets;
      if (sb >= 2) { flag('high', 'sameblock', `${sb} wallets bought in the launch block itself, bundled with the launch`, 18); caps.push(55); }
      else if (sb === 1) flag('med', 'sameblock', 'One wallet bought in the launch block itself', 8);
    }
    const ib = p.insiders.boughtPct;
    const insWho = p.v3 ? 'Creator and launch-block wallets' : 'Creator and exempt wallets';
    if (ib >= 40) { flag('high', 'insiders', `${insWho} bought ${ib.toFixed(1)}% of supply`, 35); caps.push(40); }
    else if (ib >= 20) flag('med', 'insiders', `${insWho} bought ${ib.toFixed(1)}% of supply`, 18);
    else if (ib >= 10) flag('low', 'insiders', `Insiders bought ${ib.toFixed(1)}% of supply`, 6);
    if (p.insiders.holdsPct >= 30) flag('high', 'insider_hold', `Insiders still hold ${p.insiders.holdsPct.toFixed(1)}% and can sell into buyers`, 15);
    else if (p.insiders.holdsPct >= 15) flag('med', 'insider_hold', `Insiders still hold ${p.insiders.holdsPct.toFixed(1)}%`, 8);
    if (p.open.pct >= 30 && p.open.wallets >= 3) { flag('high', 'bundle', `${p.open.pct.toFixed(1)}% of supply bought by ${p.open.wallets} wallets in the first ${C.OPEN_SECONDS} s`, 20); caps.push(55); }
    else if (p.open.pct >= 15 && p.open.wallets >= 2) flag('med', 'bundle', `${p.open.pct.toFixed(1)}% bought in the first ${C.OPEN_SECONDS} s`, 10);
    const c = p.creator;
    if (c.boughtPct >= 0.5 && c.soldOfBuyPct >= 90) { flag('high', 'dumped', `Creator sold ${Math.round(c.soldOfBuyPct)}% of their buy`, 30); caps.push(44); }
    else if (c.boughtPct >= 0.5 && c.soldOfBuyPct >= 40) flag('med', 'selling', `Creator sold ${Math.round(c.soldOfBuyPct)}% of their buy`, 12);
    if (c.holdsPct >= 15) flag('med', 'devbag', `Creator holds ${c.holdsPct.toFixed(1)}% of supply`, 10);
    else if (c.holdsPct >= 5) flag('low', 'devbag', `Creator holds ${c.holdsPct.toFixed(1)}% of supply`, 4);
    const n = c.launches || 0;
    if (n >= 50) { flag('high', 'serial', `Serial launcher: ${n} Pons launches from this wallet`, 25); caps.push(45); }
    else if (n >= 10) { flag('high', 'serial', `Serial launcher: ${n} Pons launches from this wallet`, 18); caps.push(60); }
    else if (n >= 3) flag('med', 'serial', `${n} Pons launches from this wallet`, 6);
    if (p.creatorTaxBps >= 500) flag('med', 'tax', `${(p.creatorTaxBps / 100).toFixed(1)}% creator tax on every trade`, 10);
    else if (p.creatorTaxBps >= 300) flag('low', 'tax', `${(p.creatorTaxBps / 100).toFixed(1)}% creator tax on every trade`, 4);
    if (r.holders && r.holders.top10Pct > 60) flag('high', 'top10', `Top 10 wallets hold ${r.holders.top10Pct.toFixed(1)}%`, 15);
    else if (r.holders && r.holders.top10Pct > 35) flag('med', 'top10', `Top 10 wallets hold ${r.holders.top10Pct.toFixed(1)}%`, 8);
    if (r.sim.ran && r.sim.sellOk && r.sim.roundTripLossPct > 25) flag('med', 'roundtrip', `A buy and immediate sell loses ${r.sim.roundTripLossPct.toFixed(1)}%`, 10);
    if (r.sim.ran && r.sim.buyOk && !r.sim.sellOk && !r.sim.sellUntested) flag('high', 'honeypot', 'Simulated sell failed', 100);
    if (p.snipe.nowBps > 0) flag('med', 'snipe_live', `Snipe tax still live: a buy now pays ${(p.snipe.nowBps / 100).toFixed(1)}%`, 10);
    if (ageMin != null && ageMin > 60 && p.trades.buyers <= 1 && !p.graduated) flag('low', 'dead', 'No buyers besides the creator after an hour', 6);
    if (p.v3 && p.feeRecipient && p.feeRecipient !== p.deployer) notes.push('Creator fees go to a different wallet than the creator (' + short(p.feeRecipient) + ').');
    if (r.copycats && r.copycats.length) flag('low', 'copycat', `${r.copycats.length} other launch${r.copycats.length > 1 ? 'es' : ''} today use the ticker $${r.token.symbol}`, 5);
    // good signs (no points, shown to the user)
    if (r.token.template) flag('good', 'template', 'Official Pons token template: no owner, no mint, no transfer tax, no blacklist', 0);
    if (p.v3) {
      flag('good', 'locked', 'Pons V3: the full supply sits in a Uniswap v4 pool locked forever from the first block', 0);
      if (!p.open.sameBlockWallets) flag('good', 'no_sameblock', 'Nobody bought in the launch block besides the creator', 0);
      if (p.ethInPool != null) notes.push(`${p.ethInPool.toFixed(3)} ETH sits in the locked pool position.`);
    } else {
      if (p.graduated) flag('good', 'grad', 'Graduated: liquidity sits in a permanently locked Uniswap v4 pool', 0);
      else if (p.progressPct != null) notes.push(`Bonding curve ${p.progressPct.toFixed(1)}% of the way to graduation (${p.realQuote.toFixed(3)} of ${p.threshold.toFixed(2)} ETH).`);
      if (!p.extraExempt) flag('good', 'no_exempt', 'No wallets exempted from the snipe tax besides the creator', 0);
    }
    if (ageMin != null && ageMin < 10 && !r.flags.some(f => f.sev === 'high')) { flag('low', 'new', 'Launched minutes ago: buyers are still arriving', 0); caps.push(89); }
  }

  function normalizeGoplus(t) {
    const fl = v => (v === '' || v == null ? null : String(v) === '1');
    const num = v => (v === '' || v == null ? null : Number(v));
    return { honeypot: fl(t.is_honeypot), open: fl(t.is_open_source), proxy: fl(t.is_proxy), mintable: fl(t.is_mintable), blacklist: fl(t.is_blacklisted), pausable: fl(t.transfer_pausable),
      hiddenOwner: fl(t.hidden_owner), ownerChangeBalance: fl(t.owner_change_balance), cannotSellAll: fl(t.cannot_sell_all), buyTax: num(t.buy_tax) != null ? num(t.buy_tax) * 100 : null,
      sellTax: num(t.sell_tax) != null ? num(t.sell_tax) * 100 : null, owner: t.owner_address || null, creator: t.creator_address || null, holderCount: num(t.holder_count), name: t.token_name, symbol: t.token_symbol };
  }

  /* ---------------- creator track record ---------------- */
  async function creator(addr, opt) {
    opt = opt || {};
    const a = lc(addr); if (!isAddr(a)) throw new Error('Not a valid address.');
    const head = Number(await rpc('eth_blockNumber', []));
    if (!IDX.headTs) await anchor(head);
    const all = (await launchesBy(a, head)).map(x => Object.assign(x, { ts: blockTime(x.block) })).reverse();
    const recent = all.slice(0, opt.limit || 25);
    const usd = await ethUsd().catch(() => null);
    const nm = await names(recent.map(x => x.token));
    recent.forEach(x => { if (x.v3) { x.pairToken = x.pairToken || ZERO; x.poolId = v3PoolId(x.token, x.pairToken); } });
    const r2 = recent.filter(x => !x.v3), r3 = recent.filter(x => x.v3);
    const rs = await rpcBatch(r2.flatMap(x => [ec(x.curve, '0x0902f1ac'), ec(x.curve, '0x4f1f58fd'), ec(x.curve, '0xe7c2b772'), ec(x.curve, '0x8b0bc501'), ec(x.token, '0x70a08231' + pad(a))]));
    const st3 = r3.length ? await v3State(r3) : [];
    const hold3 = r3.length ? await rpcBatch(r3.map(x => ec(x.token, '0x70a08231' + pad(a)))) : [];
    const byTok = new Map();
    r2.forEach((x, i) => {
      const rw = words(res(rs[5 * i]) || ''); const priceEth = wBig(rw[1]) > 0n ? Number(wBig(rw[0])) / Number(wBig(rw[1])) : null;
      const real = big(res(rs[5 * i + 1])), thr = big(res(rs[5 * i + 3]));
      byTok.set(x.token, { graduated: big(res(rs[5 * i + 2])) === 1n, progressPct: thr > 0n ? Math.min(100, pctOf(real, thr)) : null, realQuoteEth: eth(real),
        creatorHoldsPct: pctOf(big(res(rs[5 * i + 4])), C.SUPPLY), mcapUsd: priceEth && usd ? priceEth * 1e9 * usd : null });
    });
    r3.forEach((x, i) => {
      const t = st3[i];
      byTok.set(x.token, { v3: true, graduated: false, progressPct: null, realQuoteEth: t.ethInPool || 0, ethInPool: t.ethInPool, creatorHoldsPct: pctOf(big(res(hold3[i])), C.SUPPLY),
        mcapUsd: t.priceEth && usd && lc(x.pairToken) === ZERO ? t.priceEth * 1e9 * usd : null });
    });
    const items = recent.map((x, i) => Object.assign({ token: x.token, symbol: nm[i].symbol, name: nm[i].name, launchedAt: x.ts || null, version: x.v3 ? 3 : 2 }, byTok.get(x.token) || {}));
    // creator behaviour per launch. V2: wallets exempted from the snipe tax; V3: the tax-free opening buy (both read for the 15 newest launches),
    // insider share and creator selling from today's index when the launch is in it
    const chk = recent.slice(0, 15);
    const exl = await rpcBatch(chk.map(x => ['eth_getLogs', [x.v3
      ? { address: C.HOOK3, topics: [C.T_OPENBUY3, x.poolId], fromBlock: '0x' + x.block.toString(16), toBlock: '0x' + Math.min(head, x.block + 60).toString(16) }
      : { address: x.curve, topics: [C.T_EXEMPT], fromBlock: '0x' + x.block.toString(16), toBlock: '0x' + Math.min(head, x.block + 6000).toString(16) }]]));
    let rigged = 0, dumped = 0, judged = 0;
    items.forEach((it, i) => {
      const lg = i < 15 ? res(exl[i]) : null;
      if (recent[i].v3) {
        if (Array.isArray(lg)) {
          const ob = lg[0] ? wBig(words(lg[0].data)[1]) : 0n; it.openBuyPct = pctOf(ob, C.SUPPLY);
          if (ob > 0n && it.openBuyPct >= 0.5) it.creatorSoldPct = Math.max(0, Math.min(100, 100 - (it.creatorHoldsPct / it.openBuyPct) * 100));
        }
      } else {
        const ex = Array.isArray(lg) ? new Set(lg.map(l => tAddr(l.topics[1]))) : null;
        if (ex) { ex.delete(a); it.extraExempt = ex.size; }
      }
      const L = IDX.byToken.get(it.token); const m = L ? metricsOf(L) : null;
      if (m && (!L.v3 || L.flowTo != null)) { if (!L.v3) it.extraExempt = m.extraExempt; it.insiderBoughtPct = m.insiderBoughtPct; it.sameBlockWallets = m.sameBlockWallets; it.creatorSoldPct = m.devBoughtPct >= 0.5 ? m.devSoldOfBuyPct : it.creatorSoldPct; }
      if (it.extraExempt == null && it.openBuyPct == null && !m) return;
      judged++;
      if ((it.extraExempt || 0) >= 3 || (it.openBuyPct || 0) >= 25 || (it.sameBlockWallets || 0) >= 2 || (m && m.insiderBoughtPct >= 40)) { rigged++; it.rigged = true; }
      if (it.creatorSoldPct != null && it.creatorSoldPct >= 90) { dumped++; it.dumped = true; }
    });
    const grads = items.filter(x => x.graduated).length;
    const dead = items.filter(x => !x.graduated && (x.realQuoteEth || 0) < 0.05 && x.launchedAt && Date.now() - x.launchedAt > 3600000).length;
    const v3n = all.filter(x => x.v3).length;
    const day = Date.now() - 86400000;
    const launches24h = all.filter(x => x.ts && x.ts >= day).length;
    let score = 100;
    const n = all.length;
    if (n >= 50) score -= 45; else if (n >= 10) score -= 30; else if (n >= 3) score -= 10;
    if (items.length) score -= Math.round((dead / items.length) * 35);
    if (judged) { score -= Math.round((rigged / judged) * 45); score -= Math.round((dumped / judged) * 35); }
    score += Math.min(20, grads * 10);
    if (rigged && judged && rigged / judged >= 0.5) score = Math.min(score, 39);
    score = Math.max(0, Math.min(100, score));
    const grade = score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 55 ? 'C' : score >= 40 ? 'D' : 'F';
    return { address: a, launches: n, launchesV3: v3n, launchesV2: n - v3n, launches24h, graduated: grads, deadRecent: dead, recentChecked: items.length, items, score, grade, rigged, dumped, judged, firstLaunchAt: all.length ? all[all.length - 1].ts : null, lastLaunchAt: all.length ? all[0].ts : null };
  }

  /* ---------------- wallet check ---------------- */
  const KNOWN_SPENDERS = {}; KNOWN_SPENDERS[C.PERMIT2] = 'Permit2 (Uniswap)'; KNOWN_SPENDERS[C.UNIVERSAL_ROUTER] = 'Uniswap Universal Router'; KNOWN_SPENDERS[C.POOL_MANAGER] = 'Uniswap v4 PoolManager';
  async function wallet(addr, opt) {
    opt = opt || {};
    const log = (m, c) => { try { opt.onLog && opt.onLog(m, c); } catch (e) {} };
    const a = lc(addr); if (!isAddr(a)) throw new Error('Not a valid address.');
    const code = await rpc('eth_getCode', [a, 'latest']);
    log('Explorer: token balances');
    const [bal, toks, apprs, usd] = await Promise.all([rpc('eth_getBalance', [a, 'latest']), getJSON(BS + '/api/v2/addresses/' + a + '/token-balances', 30000), bsLogs({ topic0: C.T_APPROVAL, topic1: '0x' + pad(a), topic0_1_opr: 'and' }, 15000), ethUsd().catch(() => null)]);
    const holdings = (Array.isArray(toks) ? toks : []).filter(t => t.token && t.token.type === 'ERC-20' && t.value && t.value !== '0').map(t => {
      const d = Number(t.token.decimals || 18); const amt = Number(BigInt(t.value)) / 10 ** d; const px = Number(t.token.exchange_rate) || null;
      return { token: lc(t.token.address_hash || t.token.address), symbol: t.token.symbol || '?', name: t.token.name || '', amount: amt, priceUsd: px, valueUsd: px ? px * amt : null, logo: t.token.icon_url || '' };
    });
    // Pons tokens (V3 pool or V2 curve): price from the pool or curve when the explorer has none
    const ponsInfo = await rpcBatch(holdings.flatMap(h => [ec(C.FACTORY3, '0x3cf28b5a' + pad(h.token)), ec(C.FACTORY, '0x3cf28b5a' + pad(h.token))]));
    const pons = holdings.map((h, i) => { const l3 = decodeLaunched(res(ponsInfo[2 * i]) || ''); const l2 = l3 ? null : decodeLaunched(res(ponsInfo[2 * i + 1]) || ''); return { h, L: l3 ? Object.assign(l3, { v3: true }) : l2 }; }).filter(x => x.L);
    if (pons.length) {
      const p3 = pons.filter(x => x.L.v3), p2 = pons.filter(x => !x.L.v3);
      const s3 = p3.length ? await v3State(p3.map(x => ({ token: x.h.token, pairToken: x.L.pairToken }))) : [];
      p3.forEach((x, i) => { const pe = s3[i].priceEth; x.h.pons = true; x.h.version = 3; x.h.creator = x.L.deployer; if (!x.h.priceUsd && pe && usd && x.L.pairToken === ZERO) { x.h.priceUsd = pe * usd; x.h.valueUsd = x.h.priceUsd * x.h.amount; } });
      const rs = await rpcBatch(p2.map(x => ec(x.L.curve, '0x0902f1ac')));
      p2.forEach((x, i) => { const rw = words(res(rs[i]) || ''); const pe = wBig(rw[1]) > 0n ? Number(wBig(rw[0])) / Number(wBig(rw[1])) : null; x.h.pons = true; x.h.version = 2; x.h.curve = x.L.curve; x.h.creator = x.L.deployer; if (!x.h.priceUsd && pe && usd && x.L.pairToken === ZERO) { x.h.priceUsd = pe * usd; x.h.valueUsd = x.h.priceUsd * x.h.amount; } });
      // quick insider read for held Pons tokens from today's index
      for (const x of pons) { const L = IDX.byToken.get(x.h.token); if (L && (!L.v3 || L.flowTo != null)) { const m = metricsOf(L); Object.assign(x.h, { quick: quickScore(Object.assign({}, m, { creatorLaunches: (IDX.byDeployer.get(L.deployer) || []).length, ageMin: (Date.now() - blockTime(L.block)) / 60000 })) }); } }
    }
    holdings.sort((x, y) => (y.valueUsd || 0) - (x.valueUsd || 0));
    // approvals still open: latest Approval per (token, spender), then the live allowance
    const latest = new Map();
    for (const l of (apprs || [])) { const k = lc(l.address) + '|' + tAddr(l.topics[2]); latest.set(k, { token: lc(l.address), spender: tAddr(l.topics[2]), block: parseInt(l.blockNumber, 16) }); }
    const pairs = [...latest.values()].slice(-80);
    const live = await rpcBatch(pairs.flatMap(p => [ec(p.token, '0xdd62ed3e' + pad(a) + pad(p.spender)), ['eth_getCode', [p.spender, 'latest']]]));
    const symbols = await names(pairs.map(p => p.token));
    const approvals = pairs.map((p, i) => {
      const amt = big(res(live[2 * i])); const sc = res(live[2 * i + 1]);
      return { token: p.token, symbol: symbols[i].symbol, spender: p.spender, spenderName: KNOWN_SPENDERS[p.spender] || null, unlimited: amt >= (1n << 255n), amount: amt.toString(), spenderIsContract: !!sc && sc !== '0x', block: p.block };
    }).filter(x => x.amount !== '0');
    const risky = approvals.filter(x => !x.spenderName && (x.unlimited || !x.spenderIsContract));
    return { address: a, approvalsUnavailable: apprs == null, isContract: !!code && code !== '0x', ethBalance: eth(big(bal)), ethUsd: usd, holdings, approvals, riskyApprovals: risky, totalUsd: holdings.reduce((s, h) => s + (h.valueUsd || 0), 0) + (usd ? eth(big(bal)) * usd : 0), approvalsCapped: (apprs || []).length >= 1000 };
  }

  async function balanceOf(token, holder) {
    const [b, d] = await Promise.all([call(token, '0x70a08231' + pad(holder)), tryCall(token, '0x313ce567')]);
    const dec = Number(big(d)) || 18; const raw = big(b);
    return { raw, decimals: dec, amount: Number(raw) / 10 ** dec };
  }

  const api = { VERSION, C, scan, v3State, radar, radarEnrich, pulse, creator, wallet, balanceOf, quickScore, syncIndex, launchInfo, launchesBy, curveState, quoteBuy, quoteSell, poolKey, poolIdOf, keyHex, ethUsd, dexPairs,
    rpc, rpcBatch, getLogs, keccak256, _lim: LIM, _idx: IDX };
  if (typeof window !== 'undefined') window.OmenScan = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})();
