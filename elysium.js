/*! OMEN · elysium.js — on-chain token forensics for Elysium (Kinetiq, chain 99901) and Montra launches.
 *  No DOM access. Public API:
 *    ElyScan.scan(ca, {onLog}) -> Promise<report>
 *    ElyScan.radar({limit, blocks, fromBlock}), ElyScan.creator(addr), ElyScan.wallet(addr, {onLog}), ElyScan.balanceOf(token, holder)
 *    ElyScan.rpc(method, params), ElyScan.rpcBatch(calls), ElyScan.simulate(token, from, amount), ElyScan.dexPairs(ca), ElyScan.VERSION, ElyScan.C
 *  Nothing is signed or sent: every check is a read (eth_call / eth_getLogs) or a simulation with state overrides.
 */
(function () {
  'use strict';
  const VERSION = '1.2.0';
  const RPCS = ['https://rpc.elysium.kinetiq.xyz', 'https://rpc.elyscan.live'];
  const C = {
    CHAIN_ID: 99901,
    POOL_MANAGER: '0xe2e105d3f7209a9da11f83ccf3e7398a753823f1', // Uniswap v4 PoolManager (Elysium)
    MONTRA_LAUNCHER: '0x38d3ef3a06d18fa3286fb5deafe611be725fcd15', // emits Launch(token, creator, poolId)
    MONTRA_HOOK: '0x6b1216a40b65c83e9c9e18a562c446697b8cf8ec',
    MONTRA_MASTER: '0x10b0292fb853966d3039d80bbef98b1a9507f55f', // ERC-20 master that every Montra token clones
    MONTRA_REGISTRY: '0xf1e2fa75422f889e565f3142bdbf60b28dce2aa7',
    T_TRANSFER: '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
    T_LAUNCH: '0x4961817ce3ab7655aeb0a1693c07f08a5b793c56901461b33bb3753758244c6f',
    T_HOOKCFG: '0xcd27852bdca5ce46258d044f959c866a6e83b86a69fbab27469e232153b25e8a',
    T_INIT: '0xdd466e674ea557f56295e2d0218a125ea4b4f0f6f3307b95f85e6110838d6438',
    SLOT_1967_IMPL: '0x360894a13ba1a3210667c828492db98dca5e2076cc3735a92a3ac22fa5ff2103',
    SLOT_1967_BEACON: '0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50',
    QUOTES: { '0x063f7cc5339f92a5fd7baf3d22233044fda1f327': 'MONTRA', '0xe45a355d9e9cad2ad85f2d03e3ee3102a036acf0': 'KNTQ' },
    GRAD_X: 16.8, LPLINE_X: 142.6
  };
  const ZERO = '0x0000000000000000000000000000000000000000';
  const DEAD = '0x000000000000000000000000000000000000dead';
  const SIM_B = '0x00000000000000000000000000000000000b0b0b';
  // Probe (hand-assembled, see repo notes): calldata (token,to,amt,next) -> (ok1, received, ok2, receivedBack)
  const PROBE = '0x6020356370a0823160e01b6000526004526020610100602460006000355afa50610100516103005263a9059cbb60e01b600052602035600452604035602452600060006044600060006000355af1610200526020356370a0823160e01b6000526004526020610100602460006000355afa506101005161030051900361022052606035156100b45760003561040052306104205261022051610440526000610460526040610240608061040060006060355af1505b6080610200f3';
  // Risky admin functions (4-byte selectors, keccak verified)
  const RISKY = {
    '40c10f19': ['mint', 'Owner can mint new tokens', 30],
    'f9f92be4': ['blacklist', 'Can blacklist wallets', 30], '44337ea1': ['blacklist', 'Can blacklist wallets', 30],
    '153b0d1e': ['blacklist', 'Can blacklist wallets', 30], '455a4396': ['blacklist', 'Can blacklist wallets', 30],
    '9c0db5f3': ['blacklist', 'Can flag wallets as bots', 30], '342aa8b5': ['blacklist', 'Can flag wallets as bots', 30],
    '8d1fdf2f': ['freeze', 'Can freeze wallets', 30],
    '69fe0e2d': ['fee', 'Owner can change the tax', 20], 'c4081a4c': ['fee', 'Owner can change the tax', 20],
    '0b78f9c0': ['fee', 'Owner can change the tax', 20], '0cc835a3': ['fee', 'Owner can change the buy tax', 20],
    '8b4cee08': ['fee', 'Owner can change the sell tax', 20], 'c647b20e': ['fee', 'Owner can change the tax', 20],
    '6db79437': ['fee', 'Owner can change the tax', 20],
    '8456cb59': ['pause', 'Owner can pause transfers', 20],
    'c2e5ec04': ['trading', 'Owner controls when trading is on', 15], '8a8c523c': ['trading', 'Owner controls when trading is on', 15],
    'c9567bf9': ['trading', 'Owner controls when trading is on', 15],
    'ec28438a': ['limits', 'Owner can set max transaction size', 8], 'ea1644d5': ['limits', 'Owner can set max wallet size', 8],
    '3659cfe6': ['upgrade', 'Contract code can be replaced (upgradeable)', 25], '4f1ef286': ['upgrade', 'Contract code can be replaced (upgradeable)', 25]
  };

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
      const bytes = hex.replace(/^0x/, '').match(/.{2}/g).map(h => parseInt(h, 16));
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
  const pad = h => lc(h).replace(/^0x/, '').padStart(64, '0');
  const words = d => (lc(d).replace(/^0x/, '').match(/.{64}/g) || []);
  const wAddr = w => '0x' + w.slice(24);
  const wBig = w => BigInt('0x' + w);
  const wInt = w => { const v = BigInt('0x' + w); return v >= (1n << 255n) ? v - (1n << 256n) : v; };
  const tAddr = t => '0x' + lc(t).slice(26);
  const isAddr = a => /^0x[0-9a-fA-F]{40}$/.test(a || '');
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const units = (v, d) => { const s = 10n ** BigInt(d || 0); return Number(v / s) + Number(v % s) / Number(s); };
  const pct = (a, b) => b > 0n ? Number((a * 1000000n) / b) / 10000 : 0;

  /* ---- adaptive rate limiter (Conduit node answers -32017 or drops CORS when flooded) ---- */
  const LIM = { max: 40, rate: 40, tokens: 40, last: Date.now(), pauseUntil: 0, hits: 0 };
  // rough compute-unit weights: the node tolerates ~40 eth_blockNumber/s but far fewer eth_call / eth_getLogs
  const weight = m => (m === 'eth_getLogs' ? 7 : m === 'eth_blockNumber' || m === 'eth_chainId' ? 1 : 2.5);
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
  function throttled() { LIM.hits++; LIM.rate = Math.max(10, Math.floor(LIM.rate * 0.6)); LIM.tokens = 0; LIM.pauseUntil = Date.now() + 1200; }
  function relax() { if (LIM.rate < LIM.max) LIM.rate = Math.min(LIM.max, LIM.rate * 1.15 + 1); }
  const isRL = e => !!e && (e.code === -32017 || e.code === 429 || /rate limit/i.test(e.message || ''));
  // rpc.elyscan.live caps eth_getLogs at 20,000 blocks: only use it for small log ranges
  function urlsFor(method, params) {
    if (method !== 'eth_getLogs') return RPCS;
    const f = params && params[0] || {};
    const a = f.fromBlock && /^0x/.test(f.fromBlock) ? parseInt(f.fromBlock, 16) : null, b = f.toBlock && /^0x/.test(f.toBlock) ? parseInt(f.toBlock, 16) : null;
    return a != null && b != null && b - a <= 20000 ? RPCS : [RPCS[0]];
  }

  let rid = 0;
  async function rpc(method, params, tries) {
    let last;
    const urls = urlsFor(method, params);
    for (let attempt = 0; attempt < (tries || 4); attempt++) {
      for (const url of urls) {
        await take(weight(method));
        const ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
        const to = ac ? setTimeout(() => ac.abort(), 15000) : null;
        try {
          const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++rid, method, params }), signal: ac && ac.signal });
          if (r.status === 429) { if (to) clearTimeout(to); throttled(); last = new Error('Rate limited'); continue; }
          const j = await r.json();
          if (to) clearTimeout(to);
          if (j.error) {
            if (isRL(j.error)) { throttled(); last = new Error(j.error.message); continue; }
            const e = new Error(j.error.message || 'rpc error'); e.rpc = j.error; throw e;
          }
          relax();
          return j.result;
        } catch (e) {
          if (to) clearTimeout(to);
          if (e.rpc) throw e; // a real answer from the node (revert, bad range…)
          last = e; throttled(); // "Failed to fetch" is usually a 429 without CORS headers
        }
      }
    }
    throw last || new Error('Elysium RPC unreachable');
  }
  function busyError() { const e = new Error('The Elysium node is busy (rate limited). Nothing was judged; please retry in a few seconds.'); e.busy = true; return e; }
  const call = (to, data, from) => rpc('eth_call', [from ? { from, to, data } : { to, data }, 'latest']);
  const tryCall = async (to, data) => { try { return await call(to, data); } catch (e) { return null; } };
  function decStr(h) {
    if (!h || h === '0x') return '';
    const b = h.replace(/^0x/, '');
    try {
      if (b.length >= 128) { const len = parseInt(b.slice(64, 128), 16); if (len < 256) return decodeURIComponent(b.slice(128, 128 + len * 2).replace(/../g, '%$&')); }
      return decodeURIComponent(b.replace(/(00)+$/, '').replace(/../g, '%$&')); // bytes32 style
    } catch (e) { return ''; }
  }

  // eth_getLogs with automatic range splitting when the node refuses a big range
  async function getLogs(filter, fromBlock, toBlock, cap) {
    cap = cap || 60000;
    const out = [];
    let partial = false;
    async function range(a, b, depth) {
      if (out.length >= cap) { partial = true; return; }
      try {
        const r = await rpc('eth_getLogs', [Object.assign({}, filter, { fromBlock: '0x' + a.toString(16), toBlock: '0x' + b.toString(16) })]);
        for (const l of r) { if (out.length >= cap) { partial = true; break; } out.push(l); }
      } catch (e) {
        if (!e.rpc) throw e; // node unreachable or rate limited even after retries: report it, never pretend the history is empty
        if (depth > 14 || b - a < 2) { partial = true; return; }
        const m = Math.floor((a + b) / 2);
        await range(a, m, depth + 1); await range(m + 1, b, depth + 1);
      }
    }
    await range(fromBlock, toBlock, 0);
    return { logs: out, partial };
  }

  /* ---------------- market data ---------------- */
  async function dexPairs(ca) {
    const urls = ['https://api.dexscreener.com/tokens/v1/elysium/' + ca, 'https://api.dexscreener.com/latest/dex/tokens/' + ca];
    for (const u of urls) {
      try {
        const r = await fetch(u); if (!r.ok) continue;
        const j = await r.json();
        const pairs = (Array.isArray(j) ? j : (j.pairs || [])).filter(p => p && p.chainId === 'elysium');
        if (pairs.length) return pairs.sort((a, b) => ((b.liquidity && b.liquidity.usd) || 0) - ((a.liquidity && a.liquidity.usd) || 0));
      } catch (e) { /* next */ }
    }
    return [];
  }
  // GeckoTerminal fallback when DexScreener has no (or zero) liquidity yet — common in a token's first minutes
  async function gtPools(ca) {
    try {
      const r = await fetch('https://api.geckoterminal.com/api/v2/networks/elysium/tokens/' + ca + '/pools?page=1');
      if (!r.ok) return [];
      const j = await r.json();
      return (j.data || []).map(p => ({
        id: p.id, address: p.attributes.address, name: p.attributes.name, dex: p.relationships && p.relationships.dex && p.relationships.dex.data && p.relationships.dex.data.id,
        liquidityUsd: Number(p.attributes.reserve_in_usd || 0), priceUsd: Number(p.attributes.base_token_price_usd || 0),
        fdv: Number(p.attributes.fdv_usd || 0), marketCap: Number(p.attributes.market_cap_usd || 0),
        volume24h: Number((p.attributes.volume_usd && p.attributes.volume_usd.h24) || 0),
        txns24h: p.attributes.transactions && p.attributes.transactions.h24 ? { buys: p.attributes.transactions.h24.buys || 0, sells: p.attributes.transactions.h24.sells || 0 } : null,
        createdAt: p.attributes.pool_created_at ? Date.parse(p.attributes.pool_created_at) : null
      })).sort((a, b) => b.liquidityUsd - a.liquidityUsd);
    } catch (e) { return []; }
  }
  // Top holders from the Kinetiq explorer, through the site's same-origin proxy (/ely/* on omenagent.pro). Null elsewhere.
  async function explorerHolders(ca) {
    try {
      const r = await fetch('/ely/lists/token-holders?address=' + ca);
      if (!r.ok) return null;
      const j = await r.json();
      if (!j || !Array.isArray(j.items)) return null;
      return j.items.map(it => {
        const a = it.address || {};
        const al = a.alias && a.alias.project ? a.alias.project.title : '';
        const cats = a.alias && a.alias.project && Array.isArray(a.alias.project.categories) ? a.alias.project.categories : [];
        return { address: lc(a.hash), value: BigInt(it.value || '0'), isContract: !!a.is_contract, isScam: !!a.is_scam, name: a.name || '', project: al, isPool: cats.some(c => /dex|amm|infrastructure|liquidity|lending|bridge/i.test(c)) || /pool|pair/i.test([a.name || ''].concat((a.implementations || []).map(x => x && x.name || '')).join(' ')) };
      });
    } catch (e) { return null; }
  }
  async function copycats(ca, symbol, name, myCreated) {
    if (!symbol) return [];
    try {
      const r = await fetch('https://api.dexscreener.com/latest/dex/search?q=' + encodeURIComponent(symbol));
      const j = await r.json();
      const seen = new Map();
      for (const p of (j.pairs || [])) {
        if (p.chainId !== 'elysium' || !p.baseToken) continue;
        const a = lc(p.baseToken.address); if (a === lc(ca)) continue;
        const sameSym = lc(p.baseToken.symbol) === lc(symbol);
        const sameName = name && lc(p.baseToken.name) === lc(name);
        if (!sameSym && !sameName) continue;
        const prev = seen.get(a); const liq = (p.liquidity && p.liquidity.usd) || 0;
        if (!prev || liq > prev.liquidityUsd) seen.set(a, { address: a, symbol: p.baseToken.symbol, name: p.baseToken.name, liquidityUsd: liq, createdAt: p.pairCreatedAt || null, url: p.url, olderThanThis: !!(myCreated && p.pairCreatedAt && p.pairCreatedAt < myCreated) });
      }
      return [...seen.values()].sort((a, b) => b.liquidityUsd - a.liquidityUsd).slice(0, 8);
    } catch (e) { return []; }
  }

  /* ---------------- simulation ---------------- */
  // Moves `amount` from `from` to a fresh wallet, then sends what arrived back to `from`.
  // When `from` is the pool, leg 1 behaves like a buy and leg 2 like a sell.
  async function simulate(token, from, amount) {
    const data = '0x' + pad(token) + pad(SIM_B) + pad(amount.toString(16)) + pad(SIM_B);
    const st = {}; st[lc(from)] = { code: PROBE }; st[SIM_B] = { code: PROBE };
    try {
      const r = await rpc('eth_call', [{ to: from, data, gas: '0x1c9c380' }, 'latest', st]);
      const w = words(r).map(wBig);
      const out = { ran: true, from, amount: amount.toString(), leg1Ok: w[0] === 1n, received: w[1].toString(), leg2Ok: w[2] === 1n, returned: w[3].toString() };
      out.leg1TaxPct = out.leg1Ok && amount > 0n ? Math.max(0, 100 - Number((w[1] * 1000000n) / amount) / 10000) : null;
      out.leg2TaxPct = out.leg1Ok && out.leg2Ok && w[1] > 0n ? Math.max(0, 100 - Number((w[3] * 1000000n) / w[1]) / 10000) : null;
      return out;
    } catch (e) {
      return { ran: false, error: (e && e.message) || String(e) };
    }
  }

  /* ---------------- Montra decoding ---------------- */
  function cloneTarget(code) {
    const m = lc(code).match(/^0x363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3$/);
    return m ? '0x' + m[1] : null;
  }
  async function montraLaunch(ca) {
    const r = await getLogs({ address: C.MONTRA_LAUNCHER, topics: [C.T_LAUNCH, '0x' + pad(ca)] }, 0, Number(await rpc('eth_blockNumber', [])), 5);
    const l = r.logs[0]; if (!l) return null;
    const w = words(l.data);
    const L = {
      token: tAddr(l.topics[1]), creator: tAddr(l.topics[2]), poolId: l.topics[3],
      tx: l.transactionHash, block: Number(l.blockNumber),
      quote: w[1] ? wAddr(w[1]) : ZERO, supply: w[3] ? wBig(w[3]) : 0n, openTick: w[4] ? Number(wInt(w[4])) : null,
      feeRecipient: w[5] ? wAddr(w[5]) : null, holderRoute: w[6] ? wBig(w[6]) === 1n : false,
      creatorBuyIn: w[7] ? wBig(w[7]) : 0n, creatorBuyTokens: w[8] ? wBig(w[8]) : 0n
    };
    try {
      const [rc, blk] = await Promise.all([rpc('eth_getTransactionReceipt', [l.transactionHash]), rpc('eth_getBlockByNumber', [l.blockNumber, false])]);
      L.time = blk ? Number(blk.timestamp) * 1000 : null;
      for (const g of rc.logs) {
        const t0 = lc(g.topics[0]);
        if (t0 === C.T_HOOKCFG && lc(g.address) === C.MONTRA_HOOK) {
          const v = words(g.data).map(wBig);
          L.cfg = {
            feePips: Number(v[2] || 0n), feeAfterLinePips: Number(v[3] || 0n), protocolPips: Number(v[4] || 0n), lpPips: Number(v[5] || 0n),
            holderRewards: (v[6] || 0n) === 1n, sniperStartPips: Number(v[7] || 0n), sniperSeconds: Number(v[8] || 0n),
            gradTicks: Number(v[11] || 0n), lineTicks: Number(v[12] || 0n)
          };
        }
        if (t0 === C.T_INIT && lc(g.address) === C.POOL_MANAGER && lc(g.topics[1]) === lc(L.poolId)) {
          L.currency0 = tAddr(g.topics[2]); L.currency1 = tAddr(g.topics[3]);
          const v = words(g.data); L.hooks = wAddr(v[2]);
        }
      }
    } catch (e) { /* keep what we have */ }
    return L;
  }
  async function poolTick(poolId) {
    const slot = keccak256(pad(poolId) + pad('0x6'));
    const r = await call(C.POOL_MANAGER, '0x1e2eaeaf' + pad(slot));
    const v = BigInt(r); if (v === 0n) return null;
    let t = Number((v >> 160n) & 0xffffffn); if (t >= 0x800000) t -= 0x1000000;
    return t;
  }

  /* ---------------- holders ---------------- */
  async function holderMap(ca, fromBlock, head) {
    const r = await getLogs({ address: ca, topics: [C.T_TRANSFER] }, fromBlock, head, 20000);
    const bal = new Map(), flowOut = new Map(), flowIn = new Map();
    let firstMint = null;
    for (const l of r.logs) {
      if (l.topics.length < 3) continue;
      const f = tAddr(l.topics[1]), t = tAddr(l.topics[2]), v = l.data && l.data !== '0x' ? BigInt(l.data.slice(0, 66)) : 0n;
      if (f === ZERO && !firstMint) firstMint = l;
      bal.set(f, (bal.get(f) || 0n) - v); bal.set(t, (bal.get(t) || 0n) + v);
      flowOut.set(f, (flowOut.get(f) || 0n) + v); flowIn.set(t, (flowIn.get(t) || 0n) + v);
    }
    return { bal, flowOut, flowIn, firstMint, count: r.logs.length, partial: r.partial };
  }

  /* ---------------- main scan ---------------- */
  async function scan(caIn, opt) {
    opt = opt || {};
    const log = (m) => { try { opt.onLog && opt.onLog(m); } catch (e) { /* ignore */ } };
    const ca = lc((caIn || '').trim());
    if (!isAddr(ca)) throw new Error('Not a valid Elysium address (0x… 40 hex)');
    const rep = { version: VERSION, chain: 'elysium', chainId: C.CHAIN_ID, address: ca, scannedAt: Date.now(), flags: [], notes: [] };
    const flag = (sev, key, text, pts) => rep.flags.push({ sev, key, text, pts: pts || 0 });

    log('Reading contract on Elysium…');
    const head = Number(await rpc('eth_blockNumber', []));
    const [code, nameH, symH, decH, tsH, pairs] = await Promise.all([
      rpc('eth_getCode', [ca, 'latest']), tryCall(ca, '0x06fdde03'), tryCall(ca, '0x95d89b41'), tryCall(ca, '0x313ce567'), tryCall(ca, '0x18160ddd'), dexPairs(ca)
    ]);
    if (!code || code === '0x') throw new Error('No contract at this address on Elysium (wallet or wrong chain)');
    const decimals = decH ? Number(BigInt(decH)) : 18;
    const totalSupply = tsH ? BigInt(tsH) : 0n;
    rep.token = { name: decStr(nameH), symbol: decStr(symH), decimals, totalSupply: totalSupply.toString(), supply: units(totalSupply, decimals) };
    if (!tsH) {
      // tryCall hides errors; ask once more and only call it "not a token" when the contract itself reverts
      try { await call(ca, '0x18160ddd'); }
      catch (e) { if (!e.rpc) throw busyError(); flag('high', 'not_erc20', 'Does not answer totalSupply(): not a standard token', 40); }
    }

    // market
    const best = pairs[0] || null;
    rep.market = best ? {
      pairAddress: best.pairAddress, dexId: best.dexId, labels: best.labels || [], url: best.url,
      priceUsd: Number(best.priceUsd || 0), priceNative: Number(best.priceNative || 0), quoteSymbol: best.quoteToken && best.quoteToken.symbol,
      liquidityUsd: (best.liquidity && best.liquidity.usd) || 0, fdv: best.fdv || 0, marketCap: best.marketCap || 0,
      volume24h: (best.volume && best.volume.h24) || 0, txns24h: best.txns && best.txns.h24 || { buys: 0, sells: 0 },
      change: best.priceChange || {}, pairCreatedAt: best.pairCreatedAt || null, pairs: pairs.length,
      info: best.info || null, source: 'dexscreener'
    } : null;
    if (!rep.market || !rep.market.liquidityUsd) {
      const gp = await gtPools(ca);
      const g = gp[0];
      if (g) {
        if (!rep.market) rep.market = { pairAddress: g.address, dexId: g.dex, labels: g.address && g.address.length === 66 ? ['v4'] : [], url: 'https://www.geckoterminal.com/elysium/pools/' + g.address, priceUsd: g.priceUsd, priceNative: 0, quoteSymbol: (g.name || '').split(' / ')[1] || '', liquidityUsd: g.liquidityUsd, fdv: g.fdv, marketCap: g.marketCap, volume24h: g.volume24h, txns24h: g.txns24h || { buys: 0, sells: 0 }, change: {}, pairCreatedAt: g.createdAt, pairs: gp.length, info: null, source: 'geckoterminal' };
        else { rep.market.liquidityUsd = g.liquidityUsd; rep.market.liquiditySource = 'geckoterminal'; if (!rep.market.fdv) rep.market.fdv = g.fdv; if (!rep.market.priceUsd) rep.market.priceUsd = g.priceUsd; }
      }
    }

    // identity
    log('Checking Montra launch record…');
    const target = cloneTarget(code);
    let launch = null;
    try { launch = await montraLaunch(ca); } catch (e) { if (!e.rpc) throw busyError(); }
    if (!launch && cloneTarget(code) === C.MONTRA_MASTER) { // a Montra clone must have a launch record: retry once before judging
      await sleep(1500);
      try { launch = await montraLaunch(ca); } catch (e) { if (!e.rpc) throw busyError(); }
      if (!launch) throw busyError();
    }
    const montra = !!(launch && target === C.MONTRA_MASTER);
    rep.kind = montra ? 'montra' : (launch ? 'montra-mismatch' : 'contract');
    rep.contract = { bytes: (code.length - 2) / 2, clone: target, proxy: null, impl: null, owner: null, risky: [] };

    if (launch && !montra) flag('high', 'montra_mismatch', 'Listed by the Montra launcher but its code is not the Montra token template', 50);

    let analyseCode = code;
    if (!montra) {
      // proxies
      if (target) { rep.contract.proxy = 'EIP-1167 clone'; rep.contract.impl = target; analyseCode = await rpc('eth_getCode', [target, 'latest']).catch(() => code); }
      const [implS, beaconS] = await Promise.all([rpc('eth_getStorageAt', [ca, C.SLOT_1967_IMPL, 'latest']).catch(() => null), rpc('eth_getStorageAt', [ca, C.SLOT_1967_BEACON, 'latest']).catch(() => null)]);
      if (implS && BigInt(implS) !== 0n) {
        rep.contract.proxy = 'EIP-1967 upgradeable'; rep.contract.impl = '0x' + implS.slice(-40);
        analyseCode = await rpc('eth_getCode', [rep.contract.impl, 'latest']).catch(() => code);
        flag('high', 'upgradeable', 'Upgradeable proxy: the team can replace the token code at any time', 25);
      } else if (beaconS && BigInt(beaconS) !== 0n) {
        rep.contract.proxy = 'Beacon proxy'; rep.contract.beacon = '0x' + beaconS.slice(-40);
        const bi = await tryCall(rep.contract.beacon, '0x5c60da1b');
        if (bi && bi.length >= 66) { rep.contract.impl = '0x' + bi.slice(-40); analyseCode = await rpc('eth_getCode', [rep.contract.impl, 'latest']).catch(() => code); }
        flag('high', 'upgradeable', 'Beacon proxy: token code can be replaced', 25);
      }
      // selectors
      const hex = lc(analyseCode).slice(2), found = new Map();
      for (let i = 0; i + 10 <= hex.length; i += 2) {
        if (hex.slice(i, i + 2) === '63') { const s = hex.slice(i + 2, i + 10); if (RISKY[s] && !found.has(RISKY[s][0])) found.set(RISKY[s][0], RISKY[s]); }
      }
      // owner
      const own = await tryCall(ca, '0x8da5cb5b') || await tryCall(ca, '0x893d20e8');
      const owner = own && own.length >= 66 ? '0x' + own.slice(-40) : null;
      rep.contract.owner = owner;
      const renounced = owner && (lc(owner) === ZERO || lc(owner) === DEAD);
      rep.contract.renounced = !!renounced;
      for (const [k, v] of found) {
        if (k === 'upgrade' && rep.contract.proxy) continue;
        rep.contract.risky.push({ key: k, text: v[1] });
        const p = renounced && k !== 'upgrade' ? Math.round(v[2] / 4) : v[2];
        flag(renounced && k !== 'upgrade' ? 'low' : (v[2] >= 20 ? 'high' : 'med'), 'fn_' + k, v[1] + (renounced && k !== 'upgrade' ? ' (owner renounced)' : ''), p);
      }
      if (owner && !renounced && !found.size) flag('low', 'owner', 'Has an active owner address', 5);
      if (!owner && !found.size) rep.notes.push('No owner function and no known admin functions found in the bytecode.');
      flag('info', 'not_montra', 'Not a Montra launch: custom contract, checked by bytecode and simulation', 0);
    } else {
      rep.contract.template = 'Montra ERC-20 (no owner, no mint, no tax, no pause, no blacklist)';
      flag('good', 'montra', 'Genuine Montra token: code is an exact clone of the Montra template', 0);
    }

    // Montra specifics
    let fromBlock = 0;
    if (launch) {
      fromBlock = launch.block;
      const cfg = launch.cfg || {};
      const m = rep.montra = {
        creator: launch.creator, launchTx: launch.tx, launchBlock: launch.block, launchedAt: launch.time || null, poolId: launch.poolId,
        pairAsset: launch.quote === ZERO ? 'HYPE' : (C.QUOTES[lc(launch.quote)] || launch.quote),
        feePct: cfg.feePips != null ? cfg.feePips / 10000 : null, feeAfterLinePct: cfg.feeAfterLinePips != null ? cfg.feeAfterLinePips / 10000 : null,
        protocolPct: cfg.protocolPips != null ? cfg.protocolPips / 10000 : null,
        feeRecipient: launch.feeRecipient, holderRewards: !!(cfg.holderRewards || launch.holderRoute),
        sniper: cfg.sniperStartPips ? { startPct: cfg.sniperStartPips / 10000, seconds: cfg.sniperSeconds } : null,
        creatorBuyTokens: units(launch.creatorBuyTokens, decimals), creatorBuyPct: pct(launch.creatorBuyTokens, launch.supply || totalSupply),
        launchSupply: units(launch.supply || 0n, decimals), burnedSinceLaunchPct: launch.supply && totalSupply && launch.supply > totalSupply ? pct(launch.supply - totalSupply, launch.supply) : 0,
        creatorBuyIn: units(launch.creatorBuyIn, 18)
      };
      // price progress from the pool itself
      try {
        const tick = await poolTick(launch.poolId);
        if (tick != null && launch.openTick != null) {
          const tokenIs0 = lc(launch.currency0) === ca;
          const dt = tokenIs0 ? tick - launch.openTick : launch.openTick - tick;
          m.priceX = Math.pow(1.0001, dt);
          const g = cfg.gradTicks ? Math.pow(1.0001, cfg.gradTicks) : C.GRAD_X, ln = cfg.lineTicks ? Math.pow(1.0001, cfg.lineTicks) : C.LPLINE_X;
          m.gradX = g; m.lineX = ln;
          m.graduated = m.priceX >= g; m.pastLpLine = m.priceX >= ln;
          m.gradProgressPct = Math.max(0, Math.min(100, (Math.log(Math.max(m.priceX, 1)) / Math.log(g)) * 100));
        }
      } catch (e) { /* optional */ }
      // live fees straight from the hook (fee can only be lowered; buy fee includes anti-snipe while it runs)
      try {
        const [fNow, bNow] = await Promise.all([call(C.MONTRA_HOOK, '0xa795c647' + pad(launch.poolId) + pad(ZERO)), call(C.MONTRA_HOOK, '0x3e75c024' + pad(launch.poolId))]);
        const fn = Number(BigInt(fNow.slice(0, 66))) / 10000, bn = Number(BigInt(bNow.slice(0, 66))) / 10000;
        m.feeAtLaunchPct = m.feePct; m.feePct = fn; m.buyFeeNowPct = bn;
        if (m.feeAtLaunchPct != null && fn < m.feeAtLaunchPct) rep.notes.push(`Creator lowered the fee from ${m.feeAtLaunchPct}% to ${fn}%.`);
        if (bn > fn + 0.05) m.sniperLiveFromHook = Math.round(bn * 10) / 10;
      } catch (e) { /* fall back to launch config */ }
      // fee tier
      if (m.feePct != null) {
        const f = m.feePct;
        if (f >= 10) flag('high', 'fee', `High trade fee: ${f}% on every buy and sell`, 20);
        else if (f >= 5) flag('med', 'fee', `Trade fee ${f}% on every buy and sell`, 10);
        else if (f >= 3) flag('low', 'fee', `Trade fee ${f}% on every buy and sell`, 5);
        else if (f >= 2) flag('low', 'fee', `Trade fee ${f}% on every buy and sell`, 2);
        else flag('good', 'fee', `Lowest Montra fee tier (${f}%)`, 0);
      }
      // sniper fee
      if (m.sniperLiveFromHook) {
        m.sniper = Object.assign(m.sniper || {}, { activeNowPct: m.sniperLiveFromHook });
        const left = m.sniper.seconds && m.launchedAt ? Math.max(0, Math.ceil(m.sniper.seconds - (Date.now() - m.launchedAt) / 1000)) : null;
        flag('high', 'sniper_live', `Anti-snipe fee is live: buying now costs ${m.sniperLiveFromHook}%` + (left != null ? ` (falls to ${m.feePct}% within ${left}s)` : ''), 15);
      } else if (m.sniper && m.launchedAt) {
        const age = (Date.now() - m.launchedAt) / 1000;
        if (age < m.sniper.seconds && m.buyFeeNowPct == null) {
          const now = m.sniper.startPct - (m.sniper.startPct - (m.feePct || 0)) * (age / m.sniper.seconds);
          m.sniper.activeNowPct = Math.round(now * 10) / 10;
          flag('high', 'sniper_live', `Anti-snipe fee is live: buying now costs about ${m.sniper.activeNowPct}% (falls to ${m.feePct}% within ${Math.ceil(m.sniper.seconds - age)}s)`, 15);
        } else {
          rep.notes.push(`Launched with anti-snipe (${m.sniper.startPct}% for ${m.sniper.seconds}s); it has ended.`);
        }
      }
      if (m.holderRewards) flag('good', 'holder_rewards', 'Trade fees are paid to holders (route locked at launch)', 0);
    }

    // holders — explorer top list when the site proxy is reachable, transfer logs otherwise
    log('Reading holders and transfers…');
    const [EH, H] = await Promise.all([
      explorerHolders(ca),
      holderMap(ca, fromBlock, head).catch(e => { rep.notes.push('Transfer history could not be read: ' + (e.message || e)); return null; })
    ]);
    let creator = launch ? launch.creator : null;
    if (!creator && H && H.firstMint) {
      try { const tx = await rpc('eth_getTransactionByHash', [H.firstMint.transactionHash]); creator = tx && lc(tx.from); } catch (e) { /* ignore */ }
    }
    {
      const skip = new Set([ZERO, DEAD, C.POOL_MANAGER, C.MONTRA_HOOK]);
      const pairSet = new Set(pairs.map(p => lc(p.pairAddress)).filter(isAddr));
      const label = (a, ex) => a === C.POOL_MANAGER ? 'Uniswap v4 pool (locked)' : a === C.MONTRA_HOOK ? 'Montra hook' : a === DEAD || a === ZERO ? 'Burned'
        : pairSet.has(a) ? 'Liquidity pool' : (creator && a === lc(creator)) ? 'Creator' : (launch && a === lc(launch.feeRecipient)) ? 'Fee recipient'
        : ex && ex.project ? ex.project + (ex.isPool ? ' pool' : ex.name ? ' · ' + ex.name : '') : ex && ex.name ? ex.name : ex && ex.isContract ? 'Contract' : '';
      let rows = null, source = null;
      if (EH && EH.length) { rows = EH.map(x => [x.address, x.value, x]); source = 'explorer'; }
      else if (H && H.count) { rows = [...H.bal.entries()].filter(([, v]) => v > 0n).map(([a, v]) => [a, v, null]); source = H.partial ? 'logs-partial' : 'logs'; }
      if (rows) {
        const denom = totalSupply || rows.reduce((s, r) => s + r[1], 0n);
        rows.sort((a, b) => (b[1] > a[1] ? 1 : b[1] < a[1] ? -1 : 0));
        const wallets = rows.filter(([a, , ex]) => !skip.has(a) && !pairSet.has(a) && !(ex && ex.isPool));
        const top10 = wallets.slice(0, 10).reduce((s, r) => s + r[1], 0n);
        const balOf = a => { const r = rows.find(x => x[0] === a); return r ? r[1] : 0n; };
        const inPool = rows.filter(([a, , ex]) => a === C.POOL_MANAGER || pairSet.has(a) || (ex && ex.isPool)).reduce((s, r) => s + r[1], 0n);
        rep.holders = {
          source, count: source === 'logs' ? wallets.length : null, transfers: H ? H.count : null, partial: source === 'logs-partial',
          top: rows.slice(0, 12).map(([a, v, ex]) => ({ address: a, pct: pct(v, denom), label: label(a, ex), scam: !!(ex && ex.isScam) })),
          top10Pct: pct(top10, denom), inPoolPct: pct(inPool, denom), burnedPct: pct(balOf(DEAD), denom)
        };
        if (source === 'logs-partial') rep.notes.push('Very active token: holder figures come from the first ' + H.count + ' transfers only and may be off.');
        else {
          const t10 = rep.holders.top10Pct;
          if (t10 > 50) flag('high', 'concentration', `Top 10 wallets hold ${t10.toFixed(1)}% of supply`, 15);
          else if (t10 > 30) flag('med', 'concentration', `Top 10 wallets hold ${t10.toFixed(1)}% of supply`, 8);
          const whale = wallets[0];
          if (whale && pct(whale[1], denom) > 10 && !(creator && whale[0] === lc(creator))) flag('med', 'whale', `One wallet holds ${pct(whale[1], denom).toFixed(1)}% of supply` + (label(whale[0], whale[2]) ? ` (${label(whale[0], whale[2])})` : ''), 8);
        }
      }
      // creator behaviour: live balance from the token itself, flows only when the full history was read
      if (creator) {
        const c = lc(creator);
        const nowH = await tryCall(ca, '0x70a08231' + pad(c));
        const now = nowH ? BigInt(nowH) : 0n;
        const denom = totalSupply || 1n;
        rep.creator = { address: c, holdsPct: pct(now, denom) };
        if (H && !H.partial) {
          const got = H.flowIn.get(c) || 0n, sent = H.flowOut.get(c) || 0n;
          Object.assign(rep.creator, { receivedPct: pct(got, denom), sentPct: pct(sent, denom), soldShare: got > 0n ? Number((sent * 10000n) / got) / 100 : 0 });
          if (got > 0n && rep.creator.soldShare >= 90 && rep.creator.receivedPct >= 1) flag('med', 'creator_sold', `Creator has already sold or moved ${Math.min(100, rep.creator.soldShare).toFixed(0)}% of their tokens`, 10);
        }
        if (rep.creator.holdsPct > 10) flag('high', 'creator_bag', `Creator still holds ${rep.creator.holdsPct.toFixed(1)}% of supply`, 15);
        else if (rep.creator.holdsPct > 5) flag('med', 'creator_bag', `Creator holds ${rep.creator.holdsPct.toFixed(1)}% of supply`, 8);
      }
    }

    // creator history (Montra launcher)
    if (creator) {
      log('Looking up the creator’s other launches…');
      try {
        const r = await getLogs({ address: C.MONTRA_LAUNCHER, topics: [C.T_LAUNCH, null, '0x' + pad(creator)] }, 0, head, 2000);
        const others = r.logs.map(l => ({ token: tAddr(l.topics[1]), block: Number(l.blockNumber) })).filter(o => o.token !== ca);
        rep.creator = Object.assign(rep.creator || { address: lc(creator) }, { launches: others.length + (launch ? 1 : 0), otherTokens: others.slice(-12).reverse() });
        const n = others.length;
        if (n >= 50) flag('high', 'serial', `Serial launcher: this creator launched ${n} other tokens`, 15);
        else if (n >= 10) flag('med', 'serial', `This creator launched ${n} other tokens`, 8);
        else if (n >= 3) flag('low', 'serial', `This creator launched ${n} other tokens`, 3);
      } catch (e) { /* optional */ }
    }

    // simulation
    log('Simulating buy, sell and transfer…');
    try {
      let from = null;
      if (montra || (rep.market && (rep.market.labels || []).includes('v4'))) from = C.POOL_MANAGER;
      else if (rep.market && isAddr(rep.market.pairAddress)) from = lc(rep.market.pairAddress);
      let fromBal = from ? BigInt((await tryCall(ca, '0x70a08231' + pad(from))) || '0x0') : 0n;
      const dust = totalSupply / 1000000n; // a pool holding < 0.0001% of supply cannot give a meaningful test
      if (fromBal <= dust) { // fall back to the largest holder (explorer list first, then transfer logs)
        const cand = (EH && EH.length ? EH.map(x => [x.address, x.value]) : H ? [...H.bal.entries()] : [])
          .filter(([a, v]) => v > dust && a !== ZERO && a !== DEAD && a !== from).sort((a, b) => (b[1] > a[1] ? 1 : -1));
        if (cand[0]) { from = cand[0][0]; fromBal = BigInt((await tryCall(ca, '0x70a08231' + pad(from))) || '0x0'); }
      }
      if (from && fromBal > 0n) {
        const amt = fromBal / 1000n > 0n ? fromBal / 1000n : fromBal;
        const s = await simulate(ca, from, amt);
        s.mode = from === C.POOL_MANAGER || (rep.market && lc(rep.market.pairAddress) === from) ? 'pool' : 'holder';
        rep.sim = s;
        if (!s.ran) rep.notes.push('Simulation could not run: ' + s.error);
        else if (!s.leg1Ok) flag('high', 'sim_buy', s.mode === 'pool' ? 'Simulated buy failed: tokens could not leave the pool' : 'Simulated transfer failed', 45);
        else if (!s.leg2Ok) flag('high', 'honeypot', s.mode === 'pool' ? 'Honeypot: simulated sell back to the pool failed' : 'Tokens could not be transferred onward', 60);
        else {
          const t1 = s.leg1TaxPct || 0, t2 = s.leg2TaxPct || 0, tax = Math.max(t1, t2);
          if (tax >= 10) flag('high', 'tax', `Hidden transfer tax ${tax.toFixed(1)}% (in ${t1.toFixed(1)}% / out ${t2.toFixed(1)}%)`, 30);
          else if (tax >= 0.5) flag('med', 'tax', `Transfer tax ${tax.toFixed(1)}% (in ${t1.toFixed(1)}% / out ${t2.toFixed(1)}%)`, 10);
          else flag('good', 'sim_ok', 'Simulated buy, sell and transfer all passed with no hidden tax', 0);
        }
      } else {
        rep.sim = { ran: false, error: 'No wallet or pool with a balance to test from' };
        rep.notes.push('Simulation skipped: no balance to test from.');
      }
    } catch (e) { rep.sim = { ran: false, error: e.message || String(e) }; }

    // market risk
    const liq = rep.market ? rep.market.liquidityUsd : 0;
    const born = (rep.montra && rep.montra.launchedAt) || (rep.market && rep.market.pairCreatedAt) || null;
    rep.ageHours = born ? (Date.now() - born) / 3600000 : null;
    if (!rep.market) flag('med', 'no_market', 'No trading pair found on Elysium yet', 10);
    else if (liq < 5000) flag('high', 'thin', `Very thin liquidity ($${Math.round(liq).toLocaleString('en-US')})`, 15);
    else if (liq < 20000) flag('med', 'thin', `Liquidity under $20K ($${Math.round(liq).toLocaleString('en-US')})`, 8);
    if (rep.ageHours != null) {
      if (rep.ageHours < 1) flag('med', 'new', 'Launched less than an hour ago', 10);
      else if (rep.ageHours < 24) flag('low', 'new', 'Launched less than 24 hours ago', 5);
    }

    // copycats
    log('Checking for copies of this name…');
    rep.copycats = await copycats(ca, rep.token.symbol, rep.token.name, rep.market && rep.market.pairCreatedAt);
    const older = rep.copycats.filter(x => x.olderThanThis && x.liquidityUsd > Math.max(liq, 1000));
    if (older.length) flag('high', 'copycat', `Possible copy: an older ${rep.token.symbol} with more liquidity exists (${older[0].address.slice(0, 6)}…${older[0].address.slice(-4)})`, 20);
    else if (rep.copycats.length) flag('info', 'same_name', `${rep.copycats.length} other Elysium token(s) use the same name or ticker`, 0);

    // score
    let score = 100 - rep.flags.reduce((s, f) => s + (f.pts || 0), 0);
    score = Math.max(0, Math.min(100, Math.round(score)));
    const caps = [];
    if (!rep.sim || !rep.sim.ran) caps.push([74, 'simulation did not run']);
    if (!rep.market) caps.push([74, 'no market data']);
    if (liq && liq < 5000) caps.push([74, 'liquidity under $5K']);
    if (rep.flags.some(f => f.key === 'honeypot' || f.key === 'sim_buy')) caps.push([25, 'failed simulation']);
    if (rep.flags.some(f => f.key === 'upgradeable')) caps.push([60, 'upgradeable code']);
    if (rep.flags.some(f => f.key === 'sniper_live')) caps.push([74, 'anti-snipe fee live']);
    for (const [cap, why] of caps) if (score > cap) { score = cap; rep.notes.push(`Rating capped at ${cap}: ${why}.`); }
    rep.score = score;
    rep.verdict = score >= 75 ? 'LOW RISK' : score >= 45 ? 'ELEVATED RISK' : 'HIGH RISK';
    rep.notes.push('Platform risk: Elysium is new, runs a single sequencer and its operators can pause or change it. A clean scan is not a guarantee.');
    rep.flags.sort((a, b) => (b.pts || 0) - (a.pts || 0));
    log('Done');
    return rep;
  }

  /* ======================================================================
   *  v1.1 — batch reads, Launch Radar, creator reputation, wallet check
   * ====================================================================== */
  const T_APPROVAL = '0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925';
  let BLOCK_SEC = 0.11; // Elysium averages ~0.11 s per block (measured 30 Nov 2026); recalibrated by syncIndex()
  // In-memory index of every Montra launch in the last 24 h: one wide read, then only new blocks.
  const IDX = { from: null, to: null, list: [], seen: new Set(), byCreator: new Map(), headTs: null, headBlock: null, calibrated: false, busy: null };
  function syncIndex(hours) {
    if (IDX.busy) return IDX.busy;
    IDX.busy = syncIndexRun(hours).finally(() => { IDX.busy = null; });
    return IDX.busy;
  }
  async function syncIndexRun(hours) {
    const head = Number(await rpc('eth_blockNumber', []));
    if (!IDX.calibrated) {
      try {
        const [b1, b0] = await Promise.all([rpc('eth_getBlockByNumber', ['0x' + head.toString(16), false]), rpc('eth_getBlockByNumber', ['0x' + Math.max(1, head - 200000).toString(16), false])]);
        const dt = (Number(b1.timestamp) - Number(b0.timestamp)) / 200000; if (dt > 0.01 && dt < 5) BLOCK_SEC = dt;
        IDX.headTs = Number(b1.timestamp) * 1000; IDX.headBlock = head; IDX.calibrated = true;
      } catch (e) { /* keep default */ }
    }
    const span = Math.round(((hours || 24) * 3600) / BLOCK_SEC);
    const from = IDX.to == null ? Math.max(0, head - span) : IDX.to + 1;
    if (from <= head) {
      const r = await getLogs({ address: C.MONTRA_LAUNCHER, topics: [C.T_LAUNCH] }, from, head, 40000);
      for (const l of r.logs) {
        const L = decodeLaunch(l);
        if (IDX.seen.has(L.token)) continue; IDX.seen.add(L.token); IDX.list.push(L);
        if (!IDX.byCreator.has(L.creator)) IDX.byCreator.set(L.creator, []);
        IDX.byCreator.get(L.creator).push(L.token);
      }
      if (IDX.from == null) IDX.from = from;
      IDX.to = head;
    }
    return head;
  }
  const blockTime = (b, head) => (IDX.calibrated ? IDX.headTs + (b - IDX.headBlock) * BLOCK_SEC * 1000 : Date.now() - (head - b) * BLOCK_SEC * 1000);

  // JSON-RPC batch through the same limiter; rate-limited items are retried, others fall back to single calls.
  async function rpcBatch(calls, chunk) {
    chunk = chunk || 20;
    const out = new Array(calls.length);
    let todo = calls.map((c, i) => i);
    for (let round = 0; round < 5 && todo.length; round++) {
      const retry = [];
      for (let i = 0; i < todo.length; i += chunk) {
        const ids = todo.slice(i, i + chunk);
        await take(ids.reduce((s, k) => s + weight(calls[k][0]), 0));
        try {
          const body = ids.map(k => ({ jsonrpc: '2.0', id: k, method: calls[k][0], params: calls[k][1] }));
          const r = await fetch(RPCS[0], { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
          if (r.status === 429) { throttled(); retry.push(...ids); continue; }
          const j = await r.json();
          if (!Array.isArray(j)) { if (j && j.error && isRL(j.error)) { throttled(); retry.push(...ids); continue; } throw new Error('no batch'); }
          let rl = false;
          for (const x of j) {
            if (x.error && isRL(x.error)) { rl = true; retry.push(x.id); }
            else out[x.id] = x.error ? { error: x.error } : { result: x.result };
          }
          for (const k of ids) if (out[k] === undefined && !retry.includes(k)) retry.push(k);
          if (rl) throttled(); else relax();
        } catch (e) {
          throttled(); retry.push(...ids);
        }
      }
      todo = retry;
      if (todo.length) chunk = Math.max(5, Math.floor(chunk / 2));
    }
    for (const k of todo) { // last resort, one by one
      try { out[k] = { result: await rpc(calls[k][0], calls[k][1]) }; } catch (e) { out[k] = { error: { message: e.message } }; }
    }
    return out;
  }
  const res = x => (x && !x.error ? x.result : null);

  function decodeLaunch(l) {
    const w = words(l.data);
    return {
      token: tAddr(l.topics[1]), creator: tAddr(l.topics[2]), poolId: lc(l.topics[3]), tx: l.transactionHash, block: Number(l.blockNumber),
      quote: w[1] ? wAddr(w[1]) : ZERO, supply: w[3] ? wBig(w[3]) : 0n, openTick: w[4] ? Number(wInt(w[4])) : null,
      feeRecipient: w[5] ? wAddr(w[5]) : null, holderRoute: w[6] ? wBig(w[6]) === 1n : false,
      creatorBuyIn: w[7] ? wBig(w[7]) : 0n, creatorBuyTokens: w[8] ? wBig(w[8]) : 0n
    };
  }
  function decodeCfg(l) {
    const v = words(l.data).map(wBig);
    return { feePct: Number(v[2] || 0n) / 10000, holderRewards: (v[6] || 0n) === 1n, sniperStartPct: Number(v[7] || 0n) / 10000, sniperSeconds: Number(v[8] || 0n), gradTicks: Number(v[11] || 0n) || 28200, lineTicks: Number(v[12] || 0n) || 49600 };
  }
  const slot0Call = poolId => ['eth_call', [{ to: C.POOL_MANAGER, data: '0x1e2eaeaf' + pad(keccak256(pad(poolId) + pad('0x6'))) }, 'latest']];
  function tickOf(hex) {
    if (!hex) return null; const v = BigInt(hex); if (v === 0n) return null;
    let t = Number((v >> 160n) & 0xffffffn); if (t >= 0x800000) t -= 0x1000000; return t;
  }
  function priceMultiple(L, tick) {
    if (tick == null || L.openTick == null) return null;
    const tokenIs0 = L.quote !== ZERO && lc(L.token) < lc(L.quote);
    return Math.pow(1.0001, tokenIs0 ? tick - L.openTick : L.openTick - tick);
  }

  // Quick risk read for a launch (no simulation: every Montra token shares one audited-by-reading template).
  function quickScore(x) {
    const f = []; const add = (sev, key, text, pts) => f.push({ sev, key, text, pts });
    if (x.creatorSoldPct >= 90 && x.creatorBuyPct >= 0.5) add('high', 'dumped', `Creator sold or moved ${Math.round(x.creatorSoldPct)}% of their buy` + (x.creatorSoldMins != null ? ` within ${x.creatorSoldMins < 1 ? '1' : Math.round(x.creatorSoldMins)} min` : ''), 35);
    else if (x.creatorSoldPct >= 40 && x.creatorBuyPct >= 0.5) add('med', 'selling', `Creator sold or moved ${Math.round(x.creatorSoldPct)}% of their buy`, 15);
    if (x.creatorHoldsPct > 10) add('high', 'bag', `Creator holds ${x.creatorHoldsPct.toFixed(1)}% of supply`, 15);
    else if (x.creatorHoldsPct > 5) add('med', 'bag', `Creator holds ${x.creatorHoldsPct.toFixed(1)}% of supply`, 8);
    const nL = x.creatorLaunches || 0, span = x.creatorLaunchesSpan || '24h';
    const sTxt = span === 'all' ? `${nL} tokens launched by this creator` : `${nL} tokens launched by this creator in 24h`;
    if (span === 'all' ? nL >= 50 : nL >= 20) add('high', 'serial', 'Serial launcher: ' + sTxt, 20);
    else if (span === 'all' ? nL >= 10 : nL >= 5) add('med', 'serial', sTxt, 10);
    else if (nL >= 3) add('low', 'serial', sTxt, 4);
    if (x.feePct >= 10) add('high', 'fee', `${x.feePct}% fee on every trade`, 20);
    else if (x.feePct >= 5) add('med', 'fee', `${x.feePct}% fee on every trade`, 10);
    else if (x.feePct >= 3) add('low', 'fee', `${x.feePct}% fee on every trade`, 5);
    else if (x.feePct >= 2) add('low', 'fee', `${x.feePct}% fee on every trade`, 2);
    if (x.sniperLivePct) add('high', 'sniper', `Anti-snipe live: buying now costs ~${x.sniperLivePct}%`, 15);
    if (x.priceX != null && x.priceX < 0.5 && x.ageMin > 5) add('med', 'down', `Price ${Math.round((1 - x.priceX) * 100)}% below launch`, 8);
    if (x.holderRewards) add('good', 'rewards', 'Fees go to holders', 0);
    if (x.graduated) add('good', 'grad', 'Reached graduation (16.8×)', 0);
    let s = 100 - f.reduce((a, b) => a + b.pts, 0);
    if (x.ageMin != null && x.ageMin < 10 && !f.some(g => g.sev === 'high')) {
      add('low', 'new', 'Launched minutes ago: holders and liquidity are still forming', 0);
      s = Math.min(s, 89); // a token minutes old has no track record yet
    }
    if (x.sniperLivePct) s = Math.min(s, x.sniperLivePct >= 25 ? 44 : 74); // buying into a live anti-snipe fee loses that share at once
    if (f.some(g => g.key === 'dumped')) s = Math.min(s, 44); // the creator already exited
    if (span !== 'all' && nL >= 50) s = Math.min(s, 40); // 50+ launches a day is a token factory
    else if (f.some(g => g.key === 'serial' && g.sev === 'high')) s = Math.min(s, 60); // serial launchers rarely support a token
    else if (f.some(g => g.key === 'serial' && g.sev === 'med')) s = Math.min(s, 74);
    s = Math.max(0, Math.min(100, Math.round(s)));
    return { score: s, verdict: s >= 75 ? 'LOW RISK' : s >= 45 ? 'ELEVATED RISK' : 'HIGH RISK', flags: f.sort((a, b) => b.pts - a.pts) };
  }

  // Elysium launch activity over the last 24h, from the launch index: how much of it comes from token factories.
  async function pulse() {
    const head = await syncIndex(24);
    const cut = head - Math.round(86400 / BLOCK_SEC);
    const live = IDX.list.filter(L => L.block >= cut);
    const by = new Map();
    for (const L of live) by.set(L.creator, (by.get(L.creator) || 0) + 1);
    let serial = 0, factory = 0, single = 0;
    for (const n of by.values()) { if (n >= 20) serial += n; if (n >= 50) factory++; if (n === 1) single++; }
    const top = [...by.entries()].sort((a, b) => b[1] - a[1])[0] || null;
    return { head, launches24h: live.length, perHour: Math.round(live.length / 24), creators24h: by.size, singleLaunchCreators: single,
      serialLaunches: serial, serialSharePct: live.length ? Math.round((serial / live.length) * 100) : 0, factoryWallets: factory,
      topCreator: top ? { address: top[0], launches: top[1] } : null };
  }

  // GeckoTerminal "new pools" (20 per page, newest first): symbol, price, liquidity, volume, trades for fresh launches.
  const GT = { at: 0, pages: 0, map: new Map() };
  async function gtNew(pages) {
    if (Date.now() - GT.at < 15000 && GT.pages >= pages) return GT.map;
    const map = new Map();
    for (let p = 1; p <= pages; p++) {
      try {
        const r = await fetch('https://api.geckoterminal.com/api/v2/networks/elysium/new_pools?page=' + p);
        if (!r.ok) break;
        const j = await r.json();
        for (const d of (j.data || [])) {
          const a = d.attributes || {}; const id = lc(a.address || '');
          const tx = a.transactions && a.transactions.h24 || {};
          map.set(id, { symbol: (a.name || '').split(' / ')[0], priceUsd: Number(a.base_token_price_usd || 0), liquidityUsd: Number(a.reserve_in_usd || 0),
            volume24h: Number(a.volume_usd && a.volume_usd.h24 || 0), buys: tx.buys || 0, sells: tx.sells || 0, buyers: tx.buyers || 0, sellers: tx.sellers || 0,
            change5m: Number(a.price_change_percentage && a.price_change_percentage.m5 || 0), change1h: Number(a.price_change_percentage && a.price_change_percentage.h1 || 0),
            fdv: Number(a.fdv_usd || 0) });
        }
        if (!j.data || j.data.length < 20) break;
      } catch (e) { break; }
    }
    GT.at = Date.now(); GT.pages = pages; GT.map = map;
    return map;
  }

  // Shared enrichment for decoded launches. Light by default (3 reads per token); opt.detailed adds the creator's
  // outgoing transfers (to time any dump), the live total fee and the token name.
  async function enrich(launches, head, opt) {
    opt = opt || {};
    if (!launches.length) return [];
    const minB = Math.min(...launches.map(l => l.block)), maxB = Math.max(...launches.map(l => l.block));
    const [cfgLogs, gt] = await Promise.all([
      getLogs({ address: C.MONTRA_HOOK, topics: [C.T_HOOKCFG] }, minB, maxB, 5000).catch(() => ({ logs: [] })),
      opt.noMarket ? Promise.resolve(new Map()) : gtNew(opt.gtPages || 2)
    ]);
    const cfg = new Map(cfgLogs.logs.map(l => [lc(l.topics[1]), decodeCfg(l)]));
    const now = Date.now();
    const calls = [], slots = [];
    launches.forEach((L, i) => {
      const c = cfg.get(L.poolId) || {};
      const young = (now - blockTime(L.block, head)) / 1000 < Math.max(1800, c.sniperSeconds || 0);
      const m = gt.get(L.poolId);
      const sl = {};
      const push = (k, call) => { sl[k] = calls.length; calls.push(call); };
      push('slot0', slot0Call(L.poolId));
      push('bal', ['eth_call', [{ to: L.token, data: '0x70a08231' + pad(L.creator) }, 'latest']]);
      if (young) push('buy', ['eth_call', [{ to: C.MONTRA_HOOK, data: '0x3e75c024' + pad(L.poolId) }, 'latest']]);
      if (!m || !m.symbol) push('sym', ['eth_call', [{ to: L.token, data: '0x95d89b41' }, 'latest']]);
      if (opt.detailed) {
        if (young) push('fee', ['eth_call', [{ to: C.MONTRA_HOOK, data: '0xa795c647' + pad(L.poolId) + pad(ZERO) }, 'latest']]);
        // only a creator who bought can dump: read its outgoing transfers (with timing) just for those launches
        if (L.creatorBuyTokens > 0n) push('outs', ['eth_getLogs', [{ address: L.token, fromBlock: '0x' + L.block.toString(16), toBlock: 'latest', topics: [C.T_TRANSFER, '0x' + pad(L.creator)] }]]);
      }
      slots[i] = sl;
    });
    const R = await rpcBatch(calls, 20);
    return launches.map((L, i) => {
      const sl = slots[i]; const g = k => (sl[k] != null ? res(R[sl[k]]) : null);
      const c = cfg.get(L.poolId) || {};
      const m = gt.get(L.poolId) || null;
      const supply = L.supply || 1n;
      const priceX = priceMultiple(L, tickOf(g('slot0')));
      const holds = g('bal') && g('bal') !== '0x' ? BigInt(g('bal').slice(0, 66)) : 0n;
      const num = h => (h && h !== '0x' ? Number(BigInt(h.slice(0, 66))) / 10000 : null);
      const feeNow = num(g('fee')), buyNow = num(g('buy'));
      let sold = 0n, lastSellBlock = null;
      if (sl.outs != null) {
        const outs = Array.isArray(g('outs')) ? g('outs') : [];
        for (const t of outs) { sold += t.data && t.data !== '0x' ? BigInt(t.data.slice(0, 66)) : 0n; lastSellBlock = Number(t.blockNumber); }
      } else if (L.creatorBuyTokens > holds) sold = L.creatorBuyTokens - holds;
      const launchedAt = blockTime(L.block, head);
      const ageMin = (now - launchedAt) / 60000;
      const feePct = feeNow != null ? feeNow : (c.feePct != null ? c.feePct : null);
      const x = {
        token: L.token, symbol: (m && m.symbol) || decStr(g('sym')) || '?', name: decStr(g('name')) || '', creator: L.creator, poolId: L.poolId, tx: L.tx, block: L.block, launchedAt, ageMin,
        pairAsset: L.quote === ZERO ? 'HYPE' : (C.QUOTES[lc(L.quote)] || L.quote), feePct, feeAtLaunchPct: c.feePct != null ? c.feePct : null, buyFeeNowPct: buyNow,
        holderRewards: !!(c.holderRewards || L.holderRoute), sniper: c.sniperStartPct ? { startPct: c.sniperStartPct, seconds: c.sniperSeconds } : null,
        creatorBuyPct: pct(L.creatorBuyTokens, supply), creatorBuyIn: units(L.creatorBuyIn, 18), creatorHoldsPct: pct(holds, supply),
        creatorSoldPct: L.creatorBuyTokens > 0n ? Math.min(100, Number((sold * 10000n) / L.creatorBuyTokens) / 100) : (sold > 0n ? 100 : 0),
        creatorSoldMins: lastSellBlock != null ? ((lastSellBlock - L.block) * BLOCK_SEC) / 60 : null,
        creatorLaunches: opt.skipCreatorCounts ? null : ((IDX.byCreator.get(L.creator) || []).length || 1),
        priceX, graduated: priceX != null && priceX >= Math.pow(1.0001, c.gradTicks || 28200),
        gradProgressPct: priceX != null ? Math.max(0, Math.min(100, (Math.log(Math.max(priceX, 1)) / Math.log(Math.pow(1.0001, c.gradTicks || 28200))) * 100)) : null,
        market: m
      };
      if (buyNow != null && feePct != null && buyNow > feePct + 0.05) x.sniperLivePct = Math.round(buyNow * 10) / 10;
      Object.assign(x, quickScore(x));
      return x;
    });
  }

  // Launch Radar: newest Montra launches with a quick risk read.
  //   opt.limit (default 30), opt.sinceBlock (only launches after this block), opt.enrich (default true), opt.onPartial(items)
  async function radar(opt) {
    opt = opt || {};
    const head = await syncIndex(24);
    let list = IDX.list.slice().sort((a, b) => b.block - a.block);
    if (opt.sinceBlock != null) list = list.filter(l => l.block > opt.sinceBlock);
    const pick = list.slice(0, opt.limit || 30);
    let items = pick.map(L => ({ token: L.token, symbol: '…', name: '', creator: L.creator, poolId: L.poolId, tx: L.tx, block: L.block,
      launchedAt: blockTime(L.block, head), ageMin: (Date.now() - blockTime(L.block, head)) / 60000, pending: true,
      pairAsset: L.quote === ZERO ? 'HYPE' : (C.QUOTES[lc(L.quote)] || L.quote), creatorLaunches: (IDX.byCreator.get(L.creator) || []).length,
      creatorBuyPct: pct(L.creatorBuyTokens, L.supply || 1n) }));
    if (opt.enrich !== false && pick.length) {
      const step = opt.step || 6;
      for (let i = 0; i < pick.length; i += step) {
        const done = await enrich(pick.slice(i, i + step), head, Object.assign({ gtPages: Math.min(4, Math.ceil(pick.length / 20) + 1) }, opt));
        done.forEach((x, k) => { items[i + k] = x; });
        if (opt.onPartial) { try { opt.onPartial(items.slice(), i + done.length, pick.length); } catch (e) { /* ui error */ } }
      }
    }
    const busiest = [...IDX.byCreator.entries()].map(([creator, t]) => ({ creator, launches: t.length })).filter(x => x.launches >= 3).sort((a, b) => b.launches - a.launches).slice(0, 10);
    return { head, windowLaunches: IDX.list.length, windowHours: 24, items, busiest };
  }
  async function radarEnrich(launchItems) { // re-enrich items (e.g. after a refresh) by token address
    const head = await syncIndex(24);
    const by = new Map(IDX.list.map(L => [L.token, L]));
    return enrich(launchItems.map(x => by.get(x.token)).filter(Boolean), head, {});
  }

  // Creator reputation from every Montra launch this wallet made.
  async function creator(addr, opt) {
    opt = opt || {};
    const a = lc((addr || '').trim());
    if (!isAddr(a)) throw new Error('Not a valid address');
    const head = await syncIndex(24);
    const r = await getLogs({ address: C.MONTRA_LAUNCHER, topics: [C.T_LAUNCH, null, '0x' + pad(a)] }, 0, head, 5000);
    const all = r.logs.map(decodeLaunch).sort((x, y) => y.block - x.block);
    const sample = all.slice(0, opt.limit || 20);
    const items = [];
    for (let i = 0; i < sample.length; i += 5) {
      items.push(...await enrich(sample.slice(i, i + 5), head, { skipCreatorCounts: true, detailed: true, noMarket: true }));
      if (opt.onPartial) { try { opt.onPartial(items.length, sample.length); } catch (e) { /* ui */ } }
    }
    items.forEach(x => { x.creatorLaunches = all.length; x.creatorLaunchesSpan = 'all'; Object.assign(x, quickScore(x)); });
    const n = items.length;
    const dumpedFast = items.filter(x => x.creatorBuyPct >= 0.5 && x.creatorSoldPct >= 90 && x.creatorSoldMins != null && x.creatorSoldMins <= 60).length;
    const dumped = items.filter(x => x.creatorBuyPct >= 0.5 && x.creatorSoldPct >= 90).length;
    const graduated = items.filter(x => x.graduated).length;
    const dead = items.filter(x => x.priceX != null && x.priceX < 0.5 && x.ageMin > 60).length;
    const abandoned = items.filter(x => x.priceX != null && x.priceX <= 1.05 && x.ageMin > 60).length; // nobody bought, or it went nowhere
    const withBuy = items.filter(x => x.creatorBuyPct >= 0.5).length;
    const nameCount = {}; items.forEach(x => { const k = (x.symbol || '').toLowerCase(); nameCount[k] = (nameCount[k] || 0) + 1; });
    const reusedName = Object.entries(nameCount).filter(([k, n]) => k && n >= 3).sort((a, b) => b[1] - a[1])[0] || null;
    const first = all.length ? all[all.length - 1].block : null, last = all.length ? all[0].block : null;
    let score = 100;
    if (withBuy) score -= Math.round((dumpedFast / withBuy) * 55 + ((dumped - dumpedFast) / withBuy) * 25);
    if (all.length >= 100) score -= 40; else if (all.length >= 50) score -= 30; else if (all.length >= 10) score -= 15; else if (all.length >= 3) score -= 5;
    if (n) score -= Math.round((abandoned / n) * 25);
    if (n) score -= Math.round((dead / n) * 10);
    if (reusedName) score -= 10;
    if (n) score += Math.round((graduated / n) * 15);
    score = Math.max(0, Math.min(100, score));
    const grade = score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 55 ? 'C' : score >= 40 ? 'D' : 'F';
    const lastMs = items[0] ? items[0].launchedAt : null;
    return {
      address: a, launches: all.length, sampled: n, partial: r.partial, dumped, dumpedFast, graduated, dead, abandoned, withCreatorBuy: withBuy,
      reusedName: reusedName ? { symbol: items.find(x => (x.symbol || '').toLowerCase() === reusedName[0]).symbol, times: reusedName[1] } : null,
      firstBlock: first, lastBlock: last, lastLaunchAt: lastMs, firstLaunchAt: first != null ? blockTime(first, head) : null, launches24h: (IDX.byCreator.get(a) || []).length,
      score, grade, items,
      summary: !all.length ? 'No Montra launches from this wallet.'
        : `${all.length} launch${all.length > 1 ? 'es' : ''}; ${graduated} of the last ${n} reached graduation, ${abandoned} went nowhere after an hour` + (withBuy ? `; sold its own buy in ${dumped} of ${withBuy} (${dumpedFast} within an hour)` : '; it never bought its own tokens') + (reusedName ? `; reused the name ${items.find(x => (x.symbol || '').toLowerCase() === reusedName[0]).symbol} ${reusedName[1]} times` : '') + '.'
    };
  }

  // Wallet check: every token this address has received, current balances, value, quick risk, open approvals.
  async function wallet(addr, opt) {
    opt = opt || {};
    const log = (m) => { try { opt.onLog && opt.onLog(m); } catch (e) { /* ignore */ } };
    const a = lc((addr || '').trim());
    if (!isAddr(a)) throw new Error('Not a valid address');
    const head = Number(await rpc('eth_blockNumber', []));
    log('Finding every token this wallet received…');
    const [inL, apL, hypeH, codeH] = await Promise.all([
      getLogs({ topics: [C.T_TRANSFER, null, '0x' + pad(a)] }, 0, head, 20000),
      getLogs({ topics: [T_APPROVAL, '0x' + pad(a)] }, 0, head, 5000).catch(() => ({ logs: [] })),
      rpc('eth_getBalance', [a, 'latest']).catch(() => '0x0'),
      rpc('eth_getCode', [a, 'latest']).catch(() => '0x')
    ]);
    const tokens = [...new Set(inL.logs.filter(l => l.topics.length === 3).map(l => lc(l.address)))];
    log(`Reading balances for ${tokens.length} tokens…`);
    const calls = [];
    for (const t of tokens) calls.push(['eth_call', [{ to: t, data: '0x70a08231' + pad(a) }, 'latest']], ['eth_call', [{ to: t, data: '0x95d89b41' }, 'latest']], ['eth_call', [{ to: t, data: '0x313ce567' }, 'latest']], ['eth_getCode', [t, 'latest']]);
    const R = await rpcBatch(calls, 40);
    let held = tokens.map((t, i) => {
      const b = res(R[i * 4]); const d = res(R[i * 4 + 2]);
      return { token: t, raw: b && b !== '0x' ? BigInt(b.slice(0, 66)) : 0n, symbol: decStr(res(R[i * 4 + 1])) || '?', decimals: d && d !== '0x' ? Number(BigInt(d.slice(0, 66))) : 18, montra: cloneTarget(res(R[i * 4 + 3]) || '') === C.MONTRA_MASTER };
    }).filter(x => x.raw > 0n);
    held.forEach(x => { x.amount = units(x.raw, x.decimals); });
    // prices (DexScreener accepts up to 30 addresses per call)
    log('Pricing holdings…');
    const price = new Map();
    for (let i = 0; i < held.length; i += 30) {
      try {
        const r = await fetch('https://api.dexscreener.com/tokens/v1/elysium/' + held.slice(i, i + 30).map(x => x.token).join(','));
        const j = await r.json();
        for (const p of (Array.isArray(j) ? j : [])) {
          const k = lc(p.baseToken && p.baseToken.address); const liq = (p.liquidity && p.liquidity.usd) || 0;
          if (!price.has(k) || liq > price.get(k).liq) price.set(k, { usd: Number(p.priceUsd || 0), liq, url: p.url });
        }
      } catch (e) { /* unpriced */ }
    }
    held.forEach(x => { const p = price.get(x.token); x.priceUsd = p ? p.usd : null; x.valueUsd = p ? p.usd * x.amount : null; x.liquidityUsd = p ? p.liq : null; x.url = p ? p.url : null; });
    // quick risk for Montra holdings: who launched them and did that creator dump
    const montraHeld = held.filter(x => x.montra);
    if (montraHeld.length) {
      log('Checking the creators of your Montra tokens…');
      await syncIndex(24);
      const lr = await rpcBatch(montraHeld.map(x => ['eth_getLogs', [{ address: C.MONTRA_LAUNCHER, fromBlock: '0x0', toBlock: 'latest', topics: [C.T_LAUNCH, '0x' + pad(x.token)] }]]), 20);
      const launches = montraHeld.map((x, i) => { const r = res(lr[i]); return Array.isArray(r) && r[0] ? decodeLaunch(r[0]) : null; });
      const ok = launches.filter(Boolean);
      const en = await enrich(ok, head, {});
      const m = new Map(en.map(e => [e.token, e]));
      montraHeld.forEach(x => { const e = m.get(x.token); if (e) { x.quick = { score: e.score, verdict: e.verdict, flags: e.flags.slice(0, 3) }; x.creator = e.creator; x.priceX = e.priceX; } });
    }
    held.sort((p, q) => (q.valueUsd || 0) - (p.valueUsd || 0));
    // approvals still open
    log('Checking token approvals you have given…');
    const seen = new Map();
    for (const l of apL.logs) { if (l.topics.length < 3) continue; seen.set(lc(l.address) + '|' + tAddr(l.topics[2]), { token: lc(l.address), spender: tAddr(l.topics[2]) }); }
    const ap = [...seen.values()];
    const AR = await rpcBatch(ap.flatMap(x => [['eth_call', [{ to: x.token, data: '0xdd62ed3e' + pad(a) + pad(x.spender) }, 'latest']], ['eth_getCode', [x.spender, 'latest']]]), 40);
    // how widely used is each spender? approvals it received from anyone in the last ~hour
    const spenders = [...new Set(ap.map(x => x.spender))].slice(0, 15);
    const hourAgo = Math.max(0, head - Math.round(3600 / BLOCK_SEC));
    const PR = await rpcBatch(spenders.map(sp => ['eth_getLogs', [{ fromBlock: '0x' + hourAgo.toString(16), toBlock: '0x' + head.toString(16), topics: [T_APPROVAL, null, '0x' + pad(sp)] }]]), 5);
    const pop = new Map(spenders.map((sp, i) => { const r = res(PR[i]); return [sp, Array.isArray(r) ? r.length : null]; }));
    const known = { [C.POOL_MANAGER]: 'Uniswap v4 PoolManager', '0x000000000022d473030f116ddee9f6b43ac78ba3': 'Permit2', '0xa13f7611115752deb2b13813bdde16a5073e4b45': 'Uniswap Universal Router' };
    const approvals = ap.map((x, i) => {
      const v = res(AR[i * 2]); const amt = v && v !== '0x' ? BigInt(v.slice(0, 66)) : 0n; const code = res(AR[i * 2 + 1]) || '0x';
      const h = held.find(y => y.token === x.token);
      const used = pop.has(x.spender) ? pop.get(x.spender) : null;
      return { token: x.token, symbol: h ? h.symbol : null, spender: x.spender, spenderName: known[x.spender] || null, unlimited: amt >= (1n << 255n), amount: amt.toString(), spenderIsContract: code !== '0x', holdingValueUsd: h ? h.valueUsd : null,
        spenderApprovalsLastHour: used, spenderRare: used != null && used < 3 && !known[x.spender] };
    }).filter(x => x.amount !== '0');
    const hype = units(BigInt(hypeH || '0x0'), 18);
    const totalUsd = held.reduce((s, x) => s + (x.valueUsd || 0), 0);
    const risky = held.filter(x => x.quick && x.quick.verdict === 'HIGH RISK');
    return {
      address: a, isContract: codeH && codeH !== '0x', hype, tokens: held, tokenCount: held.length, totalUsd, partial: inL.partial,
      approvals: approvals.sort((p, q) => Number(q.unlimited) - Number(p.unlimited)),
      riskyCount: risky.length, unlimitedApprovals: approvals.filter(x => x.unlimited && !x.spenderName).length, riskyApprovals: approvals.filter(x => x.unlimited && (x.spenderRare || !x.spenderIsContract)).length
    };
  }

  // Plain ERC-20 balance read (used for the $OMEN holder tier)
  async function balanceOf(token, holder) {
    const [b, d] = await Promise.all([call(token, '0x70a08231' + pad(holder)), tryCall(token, '0x313ce567')]);
    const dec = d ? Number(BigInt(d)) : 18;
    return { raw: BigInt(b || '0x0'), decimals: dec, amount: units(BigInt(b || '0x0'), dec) };
  }

  const api = { VERSION, C, scan, rpc, rpcBatch, gtNew, simulate, dexPairs, keccak256, getLogs, radar, radarEnrich, creator, wallet, balanceOf, quickScore, syncIndex, pulse, _lim: LIM, _idx: IDX };
  if (typeof window !== 'undefined') window.ElyScan = api;
  if (typeof module !== 'undefined') module.exports = api;
})();
