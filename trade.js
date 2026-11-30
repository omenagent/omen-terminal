/* OMEN Trade Desk: non-custodial buy/sell on Elysium (Uniswap v4, native HYPE pools) with a browser stop-loss / take-profit watcher.
   OMEN never holds funds or keys: every trade is built here and signed in the user's own wallet. */
(function(){
'use strict';
const CHAIN_HEX='0x1863d',RPC='https://rpc.elysium.kinetiq.xyz',RPC2='https://rpc.elyscan.live',EXP='https://elysium.kinetiq.xyz',BRIDGE='https://elysium.kinetiq.xyz/bridge';
const UR='0xa13f7611115752deb2b13813bdde16a5073e4b45',QUOTER='0x379f556c5a748bd7cc9baf0f7a344094ac1814f5',PERMIT2='0x000000000022d473030f116ddee9f6b43ac78ba3',PM='0xe2e105d3f7209a9da11f83ccf3e7398a753823f1';
const MONTRA_HOOK='0x6b1216a40b65c83e9c9e18a562c446697b8cf8ec',INIT_T0='0xdd466e674ea557f56295e2d0218a125ea4b4f0f6f3307b95f85e6110838d6438',ZERO='0x0000000000000000000000000000000000000000';
const GAS_RESERVE=5n*10n**15n; /* keep 0.005 HYPE for gas */
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const short=a=>a?a.slice(0,6)+'…'+a.slice(-4):'';
/* ---------- abi ---------- */
const W=x=>BigInt.asUintN(256,BigInt(x)).toString(16).padStart(64,'0');
const A=a=>String(a).toLowerCase().replace(/^0x/,'').padStart(64,'0');
const hx=s=>String(s).replace(/^0x/,'');const pad=s=>s+'0'.repeat((64-s.length%64)%64);
const encBytes=b=>{b=hx(b);return W(b.length/2)+pad(b)};
const encBytesArr=arr=>{const parts=arr.map(encBytes);let off=arr.length*32;const heads=parts.map(p=>{const h=W(off);off+=p.length/2;return h});return W(arr.length)+heads.join('')+parts.join('')};
const encV4=(actions,params)=>{const a=encBytes(actions),p=encBytesArr(params);return W(0x40)+W(0x40+a.length/2)+a+p};
const keyHex=k=>[A(k.c0),A(k.c1),W(k.fee),W(BigInt.asUintN(256,BigInt(k.ts))),A(k.hooks)].join('');
const u=h=>h&&h.length>=66?BigInt(h.slice(0,66)):0n;
/* ---------- units ---------- */
const toUnits=(s,d)=>{s=String(s).trim().replace(',','.');if(!/^\d*\.?\d*$/.test(s)||s===''||s==='.')return null;const [i,f='']=s.split('.');return BigInt(i||'0')*10n**BigInt(d)+BigInt((f+'0'.repeat(d)).slice(0,d)||'0')};
const fromUnits=(v,d,dp=6)=>{const n=Number(v)/10**d;if(!isFinite(n))return '—';if(n===0)return '0';if(n>=1e6)return n.toLocaleString('en-US',{maximumFractionDigits:0});if(n>=1)return n.toLocaleString('en-US',{maximumFractionDigits:Math.min(dp,4)});return n.toPrecision(4)};
/* ---------- rpc ---------- */
let rid=0;
async function rpc(method,params,i=0){
  const url=method==='eth_getLogs'||i%2===0?RPC:RPC2;
  try{const r=await fetch(url,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:++rid,method,params})});
    const j=await r.json();if(j.error){const e=new Error(j.error.message||'RPC error');e.data=j.error.data;e.code=j.error.code;if((j.error.code===-32017||/rate limit/i.test(e.message))&&i<3){await new Promise(z=>setTimeout(z,400*(i+1)));return rpc(method,params,i+1)}throw e}return j.result}
  catch(e){if(e instanceof TypeError&&i<3){await new Promise(z=>setTimeout(z,400*(i+1)));return rpc(method,params,i+1)}throw e}}
const call=(to,data,from)=>rpc('eth_call',[from?{from,to,data}:{to,data},'latest']);
const ERRS={'8b063d73':'Price moved more than your slippage. Try again or raise slippage.','bfb22adf':'Transaction deadline passed. Try again.','5bf6f916':'Transaction deadline passed. Try again.','d81b2f2e':'Permit2 approval expired. Approve again.','f96fb071':'Permit2 allowance too low. Approve again.'};
function niceErr(e){if(!e)return 'Unknown error';if(e.code===4001||/reject|denied/i.test(e.message||''))return 'You rejected the request in your wallet.';
  const d=String(e.data?.data||e.data||'');const k=Object.keys(ERRS).find(s=>d.includes(s)||String(e.message).includes(s));if(k)return ERRS[k];
  if(/insufficient funds/i.test(e.message||''))return 'Not enough HYPE for this trade plus gas.';return (e.message||String(e)).slice(0,160)}
/* ---------- wallet ---------- */
const eth=()=>window.ethereum;
let account=null;
async function connect(){if(!eth())throw new Error('No EVM wallet found. Install MetaMask or Rabby.');const [a]=await eth().request({method:'eth_requestAccounts'});account=a;await ensureChain();return a}
async function ensureChain(){const c=await eth().request({method:'eth_chainId'});if(c===CHAIN_HEX)return;
  try{await eth().request({method:'wallet_switchEthereumChain',params:[{chainId:CHAIN_HEX}]})}
  catch(e){if(e&&(e.code===4902||e.data?.originalError?.code===4902))await eth().request({method:'wallet_addEthereumChain',params:[{chainId:CHAIN_HEX,chainName:'Elysium',nativeCurrency:{name:'HYPE',symbol:'HYPE',decimals:18},rpcUrls:[RPC],blockExplorerUrls:[EXP]}]});else throw e}
  const c2=await eth().request({method:'eth_chainId'});if(c2!==CHAIN_HEX)throw new Error('Switch your wallet to Elysium (chain 99901) to trade.')}
async function waitTx(hash,label){note(`${label}: sent, waiting for confirmation… <a href="${EXP}/tx/${esc(hash)}" target="_blank" rel="noopener">view</a>`);
  for(let i=0;i<120;i++){await new Promise(z=>setTimeout(z,1000));const r=await rpc('eth_getTransactionReceipt',[hash]).catch(()=>null);
    if(r){if(r.status==='0x1'){note(`${label}: confirmed. <a href="${EXP}/tx/${esc(hash)}" target="_blank" rel="noopener">view</a>`,'ok');return r}throw new Error(label+' failed on-chain')}}
  throw new Error(label+': not confirmed after 2 minutes. Check your wallet.')}
async function send(tx,label){await ensureChain();
  /* dry-run first so a doomed trade never asks for a signature */
  try{await rpc('eth_estimateGas',[{from:account,...tx}])}catch(e){throw new Error(niceErr(e))}
  const hash=await eth().request({method:'eth_sendTransaction',params:[{from:account,...tx}]});return waitTx(hash,label)}
/* ---------- token + pool ---------- */
let T=null; /* {ca,sym,dec,key,poolId,liq,fee,riskVerdict,riskCls} */
const keyCache={};
async function poolKeyOf(poolId){if(keyCache[poolId])return keyCache[poolId];
  /* Montra pools: one cheap eth_call to the hook; other pools: the PoolManager Initialize event */
  try{const r=hx(await call(MONTRA_HOOK,'0xca266dfe'+hx(poolId)));if(r.length>=320&&/[1-9a-f]/.test(r.slice(64,128))){const ts=BigInt.asIntN(24,BigInt('0x'+r.slice(192,256)));return keyCache[poolId]={c0:'0x'+r.slice(24,64),c1:'0x'+r.slice(88,128),fee:Number(BigInt('0x'+r.slice(128,192))),ts:Number(ts),hooks:'0x'+r.slice(280,320)}}}catch(e){}
  const logs=await rpc('eth_getLogs',[{fromBlock:'0x0',toBlock:'latest',address:PM,topics:[INIT_T0,poolId]}]);const l=(logs||[])[0];if(!l)return null;
  const d=hx(l.data);const k={c0:'0x'+l.topics[2].slice(26),c1:'0x'+l.topics[3].slice(26),fee:Number(BigInt('0x'+d.slice(0,64))),ts:Number(BigInt.asIntN(24,BigInt('0x'+d.slice(64,128)))),hooks:'0x'+d.slice(152,192)};
  return keyCache[poolId]=k}
async function findPool(ca,pairs){
  const c=(pairs||[]).filter(p=>p&&p.chainId==='elysium'&&p.dexId==='uniswap'&&/^0x[0-9a-f]{64}$/i.test(p.pairAddress||'')&&(p.baseToken?.address||'').toLowerCase()===ca.toLowerCase())
    .sort((a,b)=>(b.liquidity?.usd||0)-(a.liquidity?.usd||0)).slice(0,4);
  for(const p of c){try{const k=await poolKeyOf(p.pairAddress.toLowerCase());if(k&&k.c0===ZERO&&k.c1.toLowerCase()===ca.toLowerCase())return {key:k,poolId:p.pairAddress,liq:p.liquidity?.usd||0,url:p.url}}catch(e){}}
  return null}
async function quote(zeroForOne,amt){if(!T||!T.key||amt<=0n)return 0n;
  const r=await call(QUOTER,'0xaa9d21cb'+W(0x20)+keyHex(T.key)+W(zeroForOne?1:0)+W(amt)+W(0x100)+W(0));return u(r)}
function swapCalldata(zeroForOne,amtIn,minOut){
  const cin=zeroForOne?T.key.c0:T.key.c1,cout=zeroForOne?T.key.c1:T.key.c0;
  const swap=W(0x20)+keyHex(T.key)+W(zeroForOne?1:0)+W(amtIn)+W(minOut)+W(0x120)+W(0);
  const input=encV4('060c0f',[swap,A(cin)+W(amtIn),A(cout)+W(minOut)]);
  const cmds=encBytes('10'),ins=encBytesArr([input]);
  return '0x3593564c'+W(0x60)+W(0x60+cmds.length/2)+W(Math.floor(Date.now()/1000)+300)+cmds+ins}
const balHYPE=async a=>BigInt(await rpc('eth_getBalance',[a,'latest']));
const balTok=async a=>u(await call(T.ca,'0x70a08231'+A(a)));
/* sell needs: token -> Permit2 allowance, Permit2 -> Universal Router allowance (exact amount, 30 min) */
async function ensureApprovals(amt){
  const a1=u(await call(T.ca,'0xdd62ed3e'+A(account)+A(PERMIT2)));
  if(a1<amt){note('Step 1/2: approve '+T.sym+' for Permit2 in your wallet…');await send({to:T.ca,data:'0x095ea7b3'+A(PERMIT2)+W(amt)},'Approve '+T.sym)}
  const p=await call(PERMIT2,'0x927da105'+A(account)+A(T.ca)+A(UR));const w=BigInt('0x'+(hx(p).slice(0,64)||'0'));const exp=BigInt('0x'+(hx(p).slice(64,128)||'0'));
  if(w<amt||exp<BigInt(Math.floor(Date.now()/1000)+60)){note('Step 2/2: allow the Uniswap router to move exactly this amount (30 min) …');
    await send({to:PERMIT2,data:'0x87517c45'+A(T.ca)+A(UR)+W(amt)+W(Math.floor(Date.now()/1000)+1800)},'Permit2 allowance')}}
/* ---------- positions (stored on this device only) ---------- */
const PKEY=()=>account&&T?`omenPos:${account.toLowerCase()}:${T.ca.toLowerCase()}`:null;
const loadPos=()=>{try{return JSON.parse(localStorage.getItem(PKEY())||'null')}catch(e){return null}};
const savePos=p=>{try{p?localStorage.setItem(PKEY(),JSON.stringify(p)):localStorage.removeItem(PKEY())}catch(e){}};
/* ---------- UI ---------- */
let side='buy',slip=3,busyT=false,watchTimer=null,lastQuote=null,fired=false;
function note(html,cls){const el=$('tdNote');if(el){el.innerHTML=html;el.className='status'+(cls==='err'?' err':'')+(cls==='ok'?' ok':'')}}
function css(){if($('tdCss'))return;const s=document.createElement('style');s.id='tdCss';s.textContent=`
#tradeDesk .tgrid{display:grid;grid-template-columns:minmax(0,1.1fr) minmax(0,1fr);gap:18px}
#tradeDesk .seg{display:inline-flex;border:1px solid var(--line2);border-radius:6px;overflow:hidden}
#tradeDesk .seg button{background:none;border:0;color:var(--mute);padding:8px 18px;font:600 13px var(--sans);cursor:pointer}
#tradeDesk .seg button.on{background:var(--ivory);color:var(--obsidian)}
#tradeDesk .seg button.sell.on{background:var(--crimson);color:#fff}
#tradeDesk .row{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:12px}
#tradeDesk input{height:44px;background:var(--obsidian);border:1px solid var(--line2);border-radius:6px;color:var(--ink);padding:0 12px;font:15px var(--mono);width:100%}
#tradeDesk .amt{position:relative;margin-top:12px}#tradeDesk .amt b{position:absolute;right:10px;top:12px;font:12px var(--mono);color:var(--dim)}
#tradeDesk .chip.on{border-color:var(--ivory);color:var(--ivory)}
#tradeDesk .kv{margin-top:12px}#tradeDesk .go{margin-top:14px;width:100%;height:48px;justify-content:center;font-size:15px}
#tradeDesk .go.sell{background:var(--crimson);border-color:var(--crimson);color:#fff}
#tradeDesk .warn{margin-top:12px;padding:10px 12px;border:1px solid rgba(201,74,74,.5);border-radius:6px;font-size:13px;color:#e8b4b4}
#tradeDesk .pnl{font:600 28px var(--mono)}#tradeDesk .status.ok{color:var(--sage)}
#tradeDesk .two{display:grid;grid-template-columns:1fr 1fr;gap:8px}
@media(max-width:860px){#tradeDesk .tgrid{grid-template-columns:minmax(0,1fr)}}`;document.head.appendChild(s)}
function render(){const box=$('tradeDesk');if(!box)return;css();
  if(!T){box.innerHTML=`<p style="color:var(--mute);margin:0">Scan a token first. When it trades in a Uniswap v4 pool against native HYPE, you can buy and sell it here with your own wallet.</p>`;return}
  if(!T.key){box.innerHTML=`<p style="margin:0"><b>$${esc(T.sym)}</b> has no Uniswap v4 pool against native HYPE, so OMEN cannot route this trade yet.</p><p class="fine">You can still trade it on <a href="https://elyora.io/swap" target="_blank" rel="noopener">Elyora</a> or the pool's own page${T.url?` (<a href="${esc(T.url)}" target="_blank" rel="noopener">DexScreener</a>)`:''}.</p>`;return}
  const risky=/HIGH|HONEYPOT|FAKE/.test(T.riskVerdict||'');
  box.innerHTML=`<div class="tgrid"><div>
    <div class="row" style="margin-top:0;justify-content:space-between"><div class="seg"><button id="tdBuy" class="${side==='buy'?'on':''}">Buy</button><button id="tdSell" class="sell ${side==='sell'?'on':''}">Sell</button></div>
      <span class="mono" style="color:var(--dim);font-size:12px">$${esc(T.sym)} / HYPE · Uniswap v4${T.feeTxt?' · '+esc(T.feeTxt):''}</span></div>
    <div class="amt"><input id="tdAmt" inputmode="decimal" placeholder="0.0" autocomplete="off"><b>${side==='buy'?'HYPE':esc(T.sym)}</b></div>
    <div class="row"><button class="chip" data-pct="25">25%</button><button class="chip" data-pct="50">50%</button><button class="chip" data-pct="100">MAX</button>
      </div><div class="row"><span class="mono" style="font-size:12px;color:var(--dim)">Slippage</span>${[0.5,1,3,10].map(v=>`<button class="chip ${slip===v?'on':''}" data-slip="${v}">${v}%</button>`).join('')}</div>
    <div class="kv" id="tdQuote"><span>You receive</span><span>—</span></div>
    ${risky?`<label class="warn" style="display:block"><input type="checkbox" id="tdRisk" style="width:auto;height:auto;margin-right:8px">OMEN rated this token <b>${esc(T.riskVerdict)}</b>. I understand I can lose everything.</label>`:''}
    <button class="btn primary go ${side==='sell'?'sell':''}" id="tdGo">${account?(side==='buy'?'Buy $'+esc(T.sym):'Sell $'+esc(T.sym)):'Connect wallet'}</button>
    <div class="status" id="tdNote"></div>
  </div><div>
    <div class="kv" style="margin-top:0"><span>Wallet</span><span>${account?`<a href="${EXP}/address/${esc(account)}" target="_blank" rel="noopener">${esc(short(account))}</a>`:'Not connected'}</span>
      <span>HYPE balance</span><span id="tdBalH">—</span><span>$${esc(T.sym)} balance</span><span id="tdBalT">—</span></div>
    <div class="row"><a class="btn" href="${BRIDGE}" target="_blank" rel="noopener" style="height:36px">Top up HYPE ↗</a><span class="fine" style="margin:0">Official Kinetiq bridge, HyperEVM → Elysium. Funds stay in your wallet.</span></div>
    <div style="margin-top:18px"><div class="ct" style="margin-bottom:8px"><span>Stop loss · take profit</span><span class="mono" id="tdWatchState">off</span></div>
      <div class="two"><label class="mono" style="font-size:12px;color:var(--dim)">Stop loss %<input id="tdSL" inputmode="decimal" value="15"></label><label class="mono" style="font-size:12px;color:var(--dim)">Take profit %<input id="tdTP" inputmode="decimal" value="40"></label></div>
      <div class="kv"><span>Position</span><span id="tdPos">—</span><span>Entry cost</span><span id="tdEntry">—</span><span>Value now</span><span id="tdVal">—</span><span>P&amp;L</span><span id="tdPnl" class="pnl">—</span></div>
      <div class="row"><button class="btn" id="tdArm" style="height:38px">Watch SL/TP</button><button class="btn" id="tdStop" style="height:38px">Stop watching</button><button class="btn" id="tdSetEntry" style="height:38px">Use current value as entry</button></div>
      <p class="fine">The watcher runs in this browser tab: keep OMEN open. When a level is hit, OMEN builds the sell and your wallet asks you to confirm it. Nothing can trade without your signature, and a closed tab or a sleeping computer means no stop loss.</p></div>
  </div></div>`;
  wire();refreshBalances();restorePos();}
function wire(){
  $('tdBuy').onclick=()=>{side='buy';render()};$('tdSell').onclick=()=>{side='sell';render()};
  document.querySelectorAll('#tradeDesk [data-slip]').forEach(b=>b.onclick=()=>{slip=+b.dataset.slip;document.querySelectorAll('#tradeDesk [data-slip]').forEach(x=>x.classList.toggle('on',x===b));updQuote()});
  document.querySelectorAll('#tradeDesk [data-pct]').forEach(b=>b.onclick=async()=>{if(!account)return;const p=BigInt(b.dataset.pct);
    if(side==='buy'){let h=await balHYPE(account);h=h>GAS_RESERVE?h-GAS_RESERVE:0n;$('tdAmt').value=fromRaw(h*p/100n,18)}else{const t=await balTok(account);$('tdAmt').value=fromRaw(t*p/100n,T.dec)}updQuote()});
  $('tdAmt').oninput=()=>{clearTimeout(window.__tdq);window.__tdq=setTimeout(updQuote,350)};
  $('tdGo').onclick=go;$('tdArm').onclick=arm;$('tdStop').onclick=()=>{const p=loadPos();if(p){p.armed=false;savePos(p)}stopWatch();setWatch('off')};
  $('tdSetEntry').onclick=setEntryNow;['tdSL','tdTP'].forEach(id=>$(id).onchange=()=>{const p=loadPos();if(p){p.sl=+$('tdSL').value||0;p.tp=+$('tdTP').value||0;savePos(p)}})}
const fromRaw=(v,d)=>{const s=v.toString().padStart(d+1,'0');const i=s.slice(0,s.length-d),f=s.slice(s.length-d).replace(/0+$/,'').slice(0,8);return f?i+'.'+f:i};
async function refreshBalances(){if(!account||!T||!T.key)return;try{const [h,t]=await Promise.all([balHYPE(account),balTok(account)]);if($('tdBalH'))$('tdBalH').textContent=fromUnits(h,18)+' HYPE';if($('tdBalT'))$('tdBalT').textContent=fromUnits(t,T.dec)}catch(e){}}
async function updQuote(){const el=$('tdQuote');if(!el||!T||!T.key)return;const amt=toUnits($('tdAmt').value,side==='buy'?18:T.dec);
  if(!amt){el.innerHTML='<span>You receive</span><span>—</span>';lastQuote=null;return}
  el.innerHTML='<span>You receive</span><span>quoting…</span>';
  try{const out=await quote(side==='buy',amt);const min=out*BigInt(Math.round((100-slip)*100))/10000n;lastQuote={side,amt,out,min};
    const outDec=side==='buy'?T.dec:18,sym=side==='buy'?'$'+T.sym:'HYPE';
    el.innerHTML=`<span>You receive (est.)</span><span>${fromUnits(out,outDec)} ${esc(sym)}</span><span>Minimum after ${slip}% slippage</span><span>${fromUnits(min,outDec)} ${esc(sym)}</span>`+(T.feeTxt?`<span>Fees included</span><span>${esc(T.feeTxt)}</span>`:'')}
  catch(e){lastQuote=null;el.innerHTML=`<span>Quote</span><span style="color:var(--crimson)">${esc(niceErr(e))}</span>`}}
async function go(){if(busyT)return;
  try{busyT=true;$('tdGo').disabled=true;
    if(!account){await connect();render();return}
    if($('tdRisk')&&!$('tdRisk').checked)throw new Error('Tick the risk box first: OMEN rated this token '+T.riskVerdict+'.');
    await updQuote();const q=lastQuote;if(!q||q.out<=0n)throw new Error('Enter an amount first.');
    if(side==='buy'){const before=await balTok(account);
      const r=await send({to:UR,data:swapCalldata(true,q.amt,q.min),value:'0x'+q.amt.toString(16)},'Buy $'+T.sym);
      const after=await balTok(account);const got=after>before?after-before:q.out;
      const p=loadPos()||{cost:'0',tokens:'0'};p.cost=(BigInt(p.cost)+q.amt).toString();p.tokens=(BigInt(p.tokens)+got).toString();p.sl=+$('tdSL').value||0;p.tp=+$('tdTP').value||0;p.ts=Date.now();savePos(p);
      note(`Bought ${fromUnits(got,T.dec)} $${esc(T.sym)}. Press <b>Watch SL/TP</b> to protect it.`,'ok')}
    else{await ensureApprovals(q.amt);await updQuote();const q2=lastQuote||q;
      await send({to:UR,data:swapCalldata(false,q2.amt,q2.min)},'Sell $'+T.sym);
      const p=loadPos();if(p){const t=BigInt(p.tokens);if(q2.amt>=t)savePos(null);else{const left=t-q2.amt;p.cost=(BigInt(p.cost)*left/t).toString();p.tokens=left.toString();savePos(p)}}}
    refreshBalances();restorePos()}
  catch(e){note(esc(niceErr(e)),'err')}
  finally{busyT=false;if($('tdGo'))$('tdGo').disabled=false}}
function setWatch(t,cls){const el=$('tdWatchState');if(el){el.textContent=t;el.style.color=cls==='on'?'var(--sage)':cls==='hit'?'var(--amber)':'var(--dim)'}}
function restorePos(){const p=account&&T&&T.key?loadPos():null;if(!$('tdPos'))return;
  if(!p){$('tdPos').textContent='—';$('tdEntry').textContent='—';$('tdVal').textContent='—';$('tdPnl').textContent='—';stopWatch();setWatch('off');return}
  $('tdPos').textContent=fromUnits(BigInt(p.tokens),T.dec)+' $'+T.sym;$('tdEntry').textContent=fromUnits(BigInt(p.cost),18)+' HYPE';
  if(p.sl)$('tdSL').value=p.sl;if(p.tp)$('tdTP').value=p.tp;
  if(p.armed){startWatch()}else{setWatch('off');tick(true)}}
async function setEntryNow(){try{if(!account)await connect();const t=await balTok(account);if(t<=0n)throw new Error('You hold no $'+T.sym+' in this wallet.');
  const v=await quote(false,t);savePos({cost:v.toString(),tokens:t.toString(),sl:+$('tdSL').value||0,tp:+$('tdTP').value||0,ts:Date.now()});note('Entry set to the current value of your $'+esc(T.sym)+'.','ok');restorePos()}catch(e){note(esc(niceErr(e)),'err')}}
async function arm(){try{if(!account)await connect();const p=loadPos();if(!p)throw new Error('No position yet. Buy here first, or press "Use current value as entry".');
  p.sl=+$('tdSL').value||0;p.tp=+$('tdTP').value||0;if(!p.sl&&!p.tp)throw new Error('Set a stop loss or a take profit.');
  /* approve now so a trigger needs only one signature */
  await ensureApprovals(BigInt(p.tokens));p.armed=true;savePos(p);fired=false;
  try{if(window.Notification&&Notification.permission==='default')Notification.requestPermission()}catch(e){}
  note('Watching. Keep this tab open; your wallet will ask you to confirm the sell when a level is hit.','ok');startWatch()}catch(e){note(esc(niceErr(e)),'err')}}
function startWatch(){stopWatch();setWatch('watching','on');tick();watchTimer=setInterval(tick,4000)}
function stopWatch(){if(watchTimer)clearInterval(watchTimer);watchTimer=null}
async function tick(once){const p=loadPos();if(!p||!T||!T.key)return;try{
  const v=await quote(false,BigInt(p.tokens));const cost=BigInt(p.cost);if(cost<=0n)return;
  const pnl=(Number(v)/Number(cost)-1)*100;$('tdVal').textContent=fromUnits(v,18)+' HYPE';const el=$('tdPnl');el.textContent=(pnl>=0?'+':'')+pnl.toFixed(2)+'%';el.style.color=pnl>=0?'var(--sage)':'var(--crimson)';
  if(once||!p.armed||fired)return;
  const hitSL=p.sl>0&&pnl<=-p.sl,hitTP=p.tp>0&&pnl>=p.tp;
  if(hitSL||hitTP){fired=true;const why=hitSL?`Stop loss hit (${pnl.toFixed(1)}% ≤ −${p.sl}%)`:`Take profit hit (+${pnl.toFixed(1)}% ≥ ${p.tp}%)`;setWatch(hitSL?'stop loss hit':'take profit hit','hit');
    alertUser(why);note(esc(why)+'. Confirm the sell in your wallet.','err');
    try{side='sell';const amt=BigInt(p.tokens);const out=await quote(false,amt);const min=out*BigInt(Math.round((100-Math.max(slip,3))*100))/10000n;
      await ensureApprovals(amt);await send({to:UR,data:swapCalldata(false,amt,min)},'Auto-exit $'+T.sym);savePos(null);stopWatch();setWatch('closed');refreshBalances();restorePos()}
    catch(e){fired=false;note(esc(why)+': '+esc(niceErr(e))+' Watching again.','err')}}}
  catch(e){}}
function alertUser(msg){try{document.title='⚠ '+msg+' · OMEN'}catch(e){}
  try{if(window.Notification&&Notification.permission==='granted')new Notification('OMEN · $'+T.sym,{body:msg+'. Confirm the sell in your wallet.'})}catch(e){}
  try{const c=new (window.AudioContext||window.webkitAudioContext)();const o=c.createOscillator(),g=c.createGain();o.connect(g);g.connect(c.destination);o.frequency.value=880;g.gain.value=.08;o.start();setTimeout(()=>{o.stop();c.close()},600)}catch(e){}}
/* ---------- wiring to the scanner ---------- */
async function onScan(cur){stopWatch();fired=false;if(!cur||!cur.pair){T=null;render();return}
  const ca=cur.ca||cur.pair.baseToken.address;T={ca,sym:cur.pair.baseToken.symbol,dec:18,riskVerdict:cur.res?.verdict||'',url:cur.pair.url};render();
  try{const [dec,pairs]=await Promise.all([call(ca,'0x313ce567').then(u).catch(()=>18n),(cur.pairs&&cur.pairs.length?Promise.resolve(cur.pairs):fetch('https://api.dexscreener.com/latest/dex/tokens/'+ca).then(r=>r.json()).then(d=>d.pairs||[]).catch(()=>[]))]);
    if(T.ca!==ca)return;T.dec=Number(dec)||18;
    const mp=cur.rep?.montra?.poolId||(cur.pair.synthetic?cur.pair.pairAddress:null);let pool=null;
    if(mp){try{const k=await poolKeyOf(mp.toLowerCase());if(k&&k.c0===ZERO&&k.c1.toLowerCase()===ca.toLowerCase())pool={key:k,poolId:mp,liq:0,url:cur.pair.url}}catch(e){}}
    if(!pool)pool=await findPool(ca,pairs);if(!pool){await new Promise(z=>setTimeout(z,2000));pool=await findPool(ca,pairs)}if(T.ca!==ca)return;
    if(pool){T.key=pool.key;T.poolId=pool.poolId;const f=cur.rep?.montra?.feePct;T.feeTxt=f!=null?`Montra fee ${f}%`:cur.sec?.poolFee!=null?`pool fee ${cur.sec.poolFee}%`:''}
    if(!T.url&&pool)T.url=pool.url}catch(e){}
  if(eth()){try{const [a]=await eth().request({method:'eth_accounts'});account=a||null}catch(e){}}
  render()}
window.addEventListener('omen:scan',e=>onScan(e.detail));
if(window.ethereum&&window.ethereum.on){window.ethereum.on('accountsChanged',a=>{account=a&&a[0]||null;render()});window.ethereum.on('chainChanged',()=>refreshBalances())}
window.OmenTrade={version:'1.0.0',quote:(z,a)=>quote(z,a),get token(){return T},swapCalldata};
document.addEventListener('DOMContentLoaded',()=>render());if(document.readyState!=='loading')render();
})();
