/*! OMEN · omen-engine.js — on-chain token forensics for Robinhood Chain (chain 4663) and Pons V2 launches.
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
  const VERSION = '2.0.0';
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
    V2_START_BLOCK: 26841846, // PonsV2LaunchFactory deployed 3 Aug 2026
    TEMPLATE_SIZE: 3248, // bytes of runtime code of every Pons V2 token
    T_LAUNCH: '0x8d4aad4953d0ca700d468f3753aa14432d1b35b43ec6409f051fb6aa43a89607',
    T_GRAD: '0x0a44ef75df69c534f43cd6c1aa3ef8983065fe5fe79ef9e79f6494e6f258c259',
    T_BUY: '0xec36bf571f136799e8dc0b0b8bea4b04d8bd3d43de838aab0d5fc21d4cbfc455',
    T_SELL: '0x8113d738abdcb6b38357e9d53a54a7157861a09031b453651f0fe7fe151f59df',
    T_EXEMPT: '0xe4b7e48fbd47c2f602bacadee76ad33b16542ddb4997cfc0de04c311adcfa8c7',
    T_SNIPE: '0x3bc39a5562b28f5fe8f36cecabfbaa12bb969acf05717994709225fc412a9934',
    T_TRANSFER: '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
    T_APPROVAL: '0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925',
    SUPPLY: 10n ** 27n, // every Pons V2 launch mints 1,000,000,000 tokens with 18 decimals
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
  async function launchInfo(token) {
    const r = await call(C.FACTORY, '0x3cf28b5a' + pad(token)).catch(e => { if (e.busy) throw e; return null; });
    return r ? decodeLaunched(r) : null;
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
  function poolKey(token, pairToken) {
    const a = lc(pairToken || ZERO), b = lc(token);
    const [c0, c1] = BigInt(a) < BigInt(b) ? [a, b] : [b, a];
    return { c0, c1, fee: 0, ts: 200, hooks: C.HOOK };
  }
  const keyHex = k => [pad(k.c0), pad(k.c1), W(k.fee), W(BigInt.asUintN(256, BigInt(k.ts))), pad(k.hooks)].join('');
  const poolIdOf = k => keccak256('0x' + keyHex(k));

  /* quotes: exact amounts from the contracts themselves (curve buy/sell or the v4 quoter), as an eth_call simulation */
  async function quoteBuy(L, amountIn, from) {
    from = from || SIM;
    if (L.graduated) {
      const k = poolKey(L.token, L.pairToken); const zf = lc(k.c0) === lc(L.pairToken || ZERO);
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
    if (L.graduated) {
      const k = poolKey(L.token, L.pairToken); const zf = lc(k.c0) === lc(L.token);
      const r = await call(C.QUOTER, '0xaa9d21cb' + W(0x20) + keyHex(k) + W(zf ? 1 : 0) + W(amountIn) + W(0x100) + W(0));
      return wBig(words(r)[0]);
    }
    const r = await call(L.curve, '0xd04c6983' + W(amountIn) + W(0) + pad(from), from, tokenOverride(L.token, from, L.curve, amountIn));
    return wBig(words(r)[0]);
  }

  // every Pons V2 launch by one wallet (factory logs filtered by the indexed deployer; one address + one topic value = 10M-block chunks)
  async function launchesBy(dep, head) {
    head = head || Number(await rpc('eth_blockNumber', []));
    const r = await getLogs({ address: C.FACTORY, topics: [C.T_LAUNCH, null, null, '0x' + pad(dep)] }, C.V2_START_BLOCK, head, { concurrency: 4 });
    return r.logs.map(l => ({ token: tAddr(l.topics[1]), curve: tAddr(l.topics[2]), block: parseInt(l.blockNumber, 16) }));
  }
  // the launch record of one token: explorer first (indexed by topic1), RPC newest-first as a fallback
  async function launchLogOf(token, head) {
    const ll = await bsLogs({ address: C.FACTORY, topic0: C.T_LAUNCH, topic1: '0x' + pad(token), topic0_1_opr: 'and' }, 8000);
    if (ll && ll.length) return ll[0];
    head = head || Number(await rpc('eth_blockNumber', []));
    for (let b = head; b > C.V2_START_BLOCK; b -= 10000000) {
      const a = Math.max(C.V2_START_BLOCK, b - 9999999);
      const r = await rpc('eth_getLogs', [{ address: C.FACTORY, topics: [C.T_LAUNCH, '0x' + pad(token)], fromBlock: '0x' + a.toString(16), toBlock: '0x' + b.toString(16) }]);
      if (r && r.length) return r[0];
    }
    return null;
  }

  /* ---------------- 24h launch index ---------------- */
  let BLOCK_SEC = 0.1024;
  const IDX = { from: null, to: null, list: [], byCurve: new Map(), byToken: new Map(), byDeployer: new Map(), grads: new Set(), headTs: null, headBlock: null, busy: null };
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
    const [lr, gr] = await Promise.all([
      getLogs({ address: C.FACTORY, topics: [C.T_LAUNCH] }, from, head),
      getLogs({ address: C.FACTORY, topics: [C.T_GRAD] }, from, head)
    ]);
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
    IDX.partial = lr.partial || cr.partial;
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

  /* ---------------- quick score (radar rows) ---------------- */
  function quickScore(x) {
    const f = []; const add = (sev, key, text, pts) => f.push({ sev, key, text, pts });
    if (x.extraExempt >= 10) add('high', 'exempt', `Creator let ${x.extraExempt} extra wallets skip the snipe tax`, 25);
    else if (x.extraExempt >= 3) add('med', 'exempt', `${x.extraExempt} extra wallets skip the snipe tax`, 12);
    else if (x.extraExempt >= 1) add('low', 'exempt', `${x.extraExempt} extra wallet${x.extraExempt > 1 ? 's skip' : ' skips'} the snipe tax`, 4);
    if (x.insiderBoughtPct >= 40) add('high', 'insiders', `Creator and exempt wallets bought ${x.insiderBoughtPct.toFixed(0)}% of supply`, 35);
    else if (x.insiderBoughtPct >= 20) add('med', 'insiders', `Creator and exempt wallets bought ${x.insiderBoughtPct.toFixed(0)}% of supply`, 18);
    else if (x.insiderBoughtPct >= 10) add('low', 'insiders', `Insiders bought ${x.insiderBoughtPct.toFixed(0)}% of supply`, 6);
    if (x.openPct >= 30 && x.openWallets >= 3) add('high', 'bundle', `${x.openPct.toFixed(0)}% of supply bought by ${x.openWallets} wallets in the first ${C.OPEN_SECONDS} s`, 20);
    else if (x.openPct >= 15 && x.openWallets >= 2) add('med', 'bundle', `${x.openPct.toFixed(0)}% bought in the first ${C.OPEN_SECONDS} s`, 10);
    if (x.devBoughtPct >= 0.5 && x.devSoldOfBuyPct >= 90) add('high', 'dumped', `Creator sold ${Math.round(x.devSoldOfBuyPct)}% of their buy`, 30);
    else if (x.devBoughtPct >= 0.5 && x.devSoldOfBuyPct >= 40) add('med', 'selling', `Creator sold ${Math.round(x.devSoldOfBuyPct)}% of their buy`, 12);
    if (x.devBoughtPct >= 15) add('med', 'devbag', `Creator bought ${x.devBoughtPct.toFixed(0)}% of supply`, 10);
    const nL = x.creatorLaunches || 0;
    if (nL >= 10) add('high', 'serial', `Serial launcher: ${nL} tokens from this wallet in 24h`, 20);
    else if (nL >= 3) add('med', 'serial', `${nL} tokens from this wallet in 24h`, 8);
    if (x.creatorTaxBps >= 500) add('med', 'tax', `${(x.creatorTaxBps / 100).toFixed(1)}% creator tax on every trade`, 10);
    else if (x.creatorTaxBps >= 300) add('low', 'tax', `${(x.creatorTaxBps / 100).toFixed(1)}% creator tax on every trade`, 4);
    if (x.ageMin > 30 && x.buyers <= 1) add('low', 'dead', 'No buyers besides the creator', 6);
    if (x.graduated) add('good', 'grad', 'Graduated to a locked Uniswap v4 pool', 0);
    let s = 100 - f.reduce((a, b) => a + b.pts, 0);
    if (f.some(g => g.key === 'insiders' && g.sev === 'high')) s = Math.min(s, 40);
    if (f.some(g => g.key === 'dumped')) s = Math.min(s, 44);
    if (f.some(g => g.key === 'exempt' && g.sev === 'high')) s = Math.min(s, 50);
    else if (f.some(g => g.key === 'exempt' && g.sev === 'med')) s = Math.min(s, 70);
    if (f.some(g => g.key === 'bundle' && g.sev === 'high')) s = Math.min(s, 55);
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
    const rs = await rpcBatch(items.flatMap(L => [ec(L.curve, '0x0902f1ac'), ec(L.curve, '0x4f1f58fd'), ec(L.curve, '0xc1bb8901'), ec(L.curve, '0xe7c2b772'), ec(L.curve, '0xd7e1ef39' + pad(SIM))]));
    return items.map((L, i) => {
      const rw = words(res(rs[5 * i]) || ''); const qr = wBig(rw[0]), tr = wBig(rw[1]);
      return { priceEth: tr > 0n ? Number(qr) / Number(tr) : null, realQuote: big(res(rs[5 * i + 1])), creatorTaxBps: Number(big(res(rs[5 * i + 2]))), graduated: big(res(rs[5 * i + 3])) === 1n, snipeNowBps: Number(big(res(rs[5 * i + 4]))) };
    });
  }
  function radarItem(L, nm, st, usd) {
    const ageMin = (Date.now() - blockTime(L.block)) / 60000;
    const m = insiderMetrics(L);
    const graduated = IDX.grads.has(L.token) || (st && st.graduated);
    const x = Object.assign({}, m, { token: L.token, curve: L.curve, creator: L.deployer, symbol: nm ? nm.symbol : '?', name: nm ? nm.name : '', block: L.block, tx: L.tx,
      launchedAt: blockTime(L.block), ageMin, native: lc(L.pairToken) === ZERO, pairToken: L.pairToken, creatorLaunches: (IDX.byDeployer.get(L.deployer) || []).length,
      creatorTaxBps: st ? st.creatorTaxBps : 0, graduated, snipeNowPct: st ? st.snipeNowBps / 100 : 0,
      progressPct: st && L.threshold > 0n ? Math.min(100, pctOf(st.realQuote, L.threshold)) : null,
      priceEth: st ? st.priceEth : null });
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
    const [nms, sts] = await Promise.all([names(list.map(L => L.token)), liveState(list)]);
    return list.map((L, i) => radarItem(L, nms[i], sts[i], usd));
  }
  async function pulse() {
    const head = await syncIndex(24);
    const cut = head - Math.round(86400 / BLOCK_SEC);
    const live = IDX.list.filter(L => L.block >= cut);
    let extra = 0, extra10 = 0, ins40 = 0, dumped = 0, traded = 0, creators = new Set(), serial = 0;
    for (const L of live) {
      const m = insiderMetrics(L); creators.add(L.deployer);
      if (m.extraExempt >= 1) extra++; if (m.extraExempt >= 10) extra10++;
      if (m.insiderBoughtPct >= 40) ins40++;
      if (m.devBoughtPct >= 0.5 && m.devSoldOfBuyPct >= 90) dumped++;
      if (m.buyers > 1) traded++;
      if ((IDX.byDeployer.get(L.deployer) || []).length >= 3) serial++;
    }
    const n = live.length || 1;
    const grads = [...IDX.grads].length;
    return { head, launches24h: live.length, perHour: Math.round(live.length / 24), creators24h: creators.size, graduated24h: grads,
      extraExemptLaunches: extra, extraExemptPct: Math.round((extra / n) * 100), heavyExemptLaunches: extra10, insiderHeavyLaunches: ins40, insiderHeavyPct: Math.round((ins40 / n) * 100),
      devDumped: dumped, devDumpedPct: Math.round((dumped / n) * 100), tradedLaunches: traded, serialLaunches: serial, partial: !!IDX.partial };
  }

  /* ---------------- full scan ---------------- */
  const SYSTEM = new Set([ZERO, DEAD, C.POOL_MANAGER, C.LOCKER, C.BUYBACK_VAULT, C.FEE_ESCROW, C.HOOK, C.FACTORY, C.LAUNCH_ROUTER, C.GRAD_EXECUTOR, C.POSITION_MANAGER].map(lc));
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
      template: !!lt && backFactory === C.FACTORY && backCurve === lc(lt.curve) && (code.length - 2) / 2 === C.TEMPLATE_SIZE, logo: '', description: '', socials: '' };
    if (!res(basics[3])) flag('high', 'not_erc20', 'Does not answer totalSupply(): not a standard token', 40);
    const usdP = ethUsd().catch(() => null);
    const report = { kind: lt ? 'pons' : 'token', version: VERSION, chain: 'robinhood', token, market: {}, pons: null, holders: null, sim: { ran: false }, security: null, flags, notes, copycats: [] };

    if (lt) {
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
      log('Not a Pons V2 launch: running the general token checks (GoPlus, DexScreener, explorer)');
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
        const sys = new Set(SYSTEM); if (report.pons) sys.add(report.pons.curve);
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
    const ib = p.insiders.boughtPct;
    if (ib >= 40) { flag('high', 'insiders', `Creator and exempt wallets bought ${ib.toFixed(1)}% of supply`, 35); caps.push(40); }
    else if (ib >= 20) flag('med', 'insiders', `Creator and exempt wallets bought ${ib.toFixed(1)}% of supply`, 18);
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
    if (r.copycats && r.copycats.length) flag('low', 'copycat', `${r.copycats.length} other launch${r.copycats.length > 1 ? 'es' : ''} today use the ticker $${r.token.symbol}`, 5);
    // good signs (no points, shown to the user)
    if (r.token.template) flag('good', 'template', 'Official Pons V2 token template: no owner, no mint, no transfer tax, no blacklist', 0);
    if (p.graduated) flag('good', 'grad', 'Graduated: liquidity sits in a permanently locked Uniswap v4 pool', 0);
    else if (p.progressPct != null) notes.push(`Bonding curve ${p.progressPct.toFixed(1)}% of the way to graduation (${p.realQuote.toFixed(3)} of ${p.threshold.toFixed(2)} ETH).`);
    if (!p.extraExempt) flag('good', 'no_exempt', 'No wallets exempted from the snipe tax besides the creator', 0);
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
    const rs = await rpcBatch(recent.flatMap(x => [ec(x.curve, '0x0902f1ac'), ec(x.curve, '0x4f1f58fd'), ec(x.curve, '0xe7c2b772'), ec(x.curve, '0x8b0bc501'), ec(x.token, '0x70a08231' + pad(a))]));
    const items = recent.map((x, i) => {
      const rw = words(res(rs[5 * i]) || ''); const priceEth = wBig(rw[1]) > 0n ? Number(wBig(rw[0])) / Number(wBig(rw[1])) : null;
      const real = big(res(rs[5 * i + 1])), thr = big(res(rs[5 * i + 3]));
      return { token: x.token, symbol: nm[i].symbol, name: nm[i].name, launchedAt: x.ts || null, graduated: big(res(rs[5 * i + 2])) === 1n, progressPct: thr > 0n ? Math.min(100, pctOf(real, thr)) : null,
        realQuoteEth: eth(real), creatorHoldsPct: pctOf(big(res(rs[5 * i + 4])), C.SUPPLY), mcapUsd: priceEth && usd ? priceEth * 1e9 * usd : null };
    });
    // creator behaviour per launch: wallets exempted from the snipe tax (read for every recent launch),
    // insider share and creator selling (from today's index when the launch is in it)
    const exl = await rpcBatch(recent.slice(0, 15).map(x => ['eth_getLogs', [{ address: x.curve, topics: [C.T_EXEMPT], fromBlock: '0x' + x.block.toString(16), toBlock: '0x' + Math.min(head, x.block + 6000).toString(16) }]]));
    let rigged = 0, dumped = 0, judged = 0;
    items.forEach((it, i) => {
      const lg = i < 15 ? res(exl[i]) : null;
      const ex = Array.isArray(lg) ? new Set(lg.map(l => tAddr(l.topics[1]))) : null;
      if (ex) { ex.delete(a); it.extraExempt = ex.size; }
      const L = IDX.byToken.get(it.token); const m = L ? insiderMetrics(L) : null;
      if (m) { it.extraExempt = m.extraExempt; it.insiderBoughtPct = m.insiderBoughtPct; it.creatorSoldPct = m.devBoughtPct >= 0.5 ? m.devSoldOfBuyPct : null; }
      if (it.extraExempt == null && !m) return;
      judged++;
      if ((it.extraExempt || 0) >= 3 || (m && m.insiderBoughtPct >= 40)) { rigged++; it.rigged = true; }
      if (it.creatorSoldPct != null && it.creatorSoldPct >= 90) { dumped++; it.dumped = true; }
    });
    const grads = items.filter(x => x.graduated).length;
    const dead = items.filter(x => !x.graduated && x.realQuoteEth < 0.05 && x.launchedAt && Date.now() - x.launchedAt > 3600000).length;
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
    return { address: a, launches: n, launches24h, graduated: grads, deadRecent: dead, recentChecked: items.length, items, score, grade, rigged, dumped, judged, firstLaunchAt: all.length ? all[all.length - 1].ts : null, lastLaunchAt: all.length ? all[0].ts : null };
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
    // Pons V2 tokens: price from their curve when the explorer has none
    const ponsInfo = await rpcBatch(holdings.map(h => ec(C.FACTORY, '0x3cf28b5a' + pad(h.token))));
    const pons = holdings.map((h, i) => ({ h, L: decodeLaunched(res(ponsInfo[i]) || '') })).filter(x => x.L);
    if (pons.length) {
      const rs = await rpcBatch(pons.map(x => ec(x.L.curve, '0x0902f1ac')));
      pons.forEach((x, i) => { const rw = words(res(rs[i]) || ''); const pe = wBig(rw[1]) > 0n ? Number(wBig(rw[0])) / Number(wBig(rw[1])) : null; x.h.pons = true; x.h.curve = x.L.curve; x.h.creator = x.L.deployer; if (!x.h.priceUsd && pe && usd && x.L.pairToken === ZERO) { x.h.priceUsd = pe * usd; x.h.valueUsd = x.h.priceUsd * x.h.amount; } });
      // quick insider read for held Pons tokens from today's index
      for (const x of pons) { const L = IDX.byToken.get(x.h.token); if (L) { const m = insiderMetrics(L); Object.assign(x.h, { quick: quickScore(Object.assign({}, m, { creatorLaunches: (IDX.byDeployer.get(L.deployer) || []).length, ageMin: (Date.now() - blockTime(L.block)) / 60000 })) }); } }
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

  const api = { VERSION, C, scan, radar, radarEnrich, pulse, creator, wallet, balanceOf, quickScore, syncIndex, launchInfo, launchesBy, curveState, quoteBuy, quoteSell, poolKey, poolIdOf, keyHex, ethUsd, dexPairs,
    rpc, rpcBatch, getLogs, keccak256, _lim: LIM, _idx: IDX };
  if (typeof window !== 'undefined') window.OmenScan = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})();
