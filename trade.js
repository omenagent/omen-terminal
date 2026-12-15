/* OMEN Trade Desk: non-custodial buy/sell of Pons tokens on Robinhood Chain: Pons V3 and graduated V2 tokens in their locked Uniswap v4 pool, V2 tokens on their bonding curve,
   in the locked Uniswap v4 pool, with a browser stop-loss / take-profit watcher.
   OMEN never holds funds or keys: every trade is built here and signed in the user's own wallet. Needs omen-engine.js (window.OmenScan). */
(function(){
'use strict';
const CHAIN_HEX='0x1237',RPC='https://rpc.mainnet.chain.robinhood.com',EXP='https://robinhoodchain.blockscout.com';
const ZERO='0x0000000000000000000000000000000000000000';
const GAS_RESERVE=5n*10n**14n; /* keep 0.0005 ETH for gas */
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const short=a=>a?a.slice(0,6)+'…'+a.slice(-4):'';
const E=()=>window.OmenScan;
/* ---------- abi ---------- */
const W=x=>BigInt.asUintN(256,BigInt(x)).toString(16).padStart(64,'0');
const A=a=>String(a).toLowerCase().replace(/^0x/,'').padStart(64,'0');
const hx=s=>String(s).replace(/^0x/,'');const pad=s=>s+'0'.repeat((64-s.length%64)%64);
const encBytes=b=>{b=hx(b);return W(b.length/2)+pad(b)};
const encBytesArr=arr=>{const parts=arr.map(encBytes);let off=arr.length*32;const heads=parts.map(p=>{const h=W(off);off+=p.length/2;return h});return W(arr.length)+heads.join('')+parts.join('')};
const encV4=(actions,params)=>{const a=encBytes(actions),p=encBytesArr(params);return W(0x40)+W(0x40+a.length/2)+a+p};
const u=h=>h&&h.length>=66?BigInt(h.slice(0,66)):0n;
/* ---------- units ---------- */
const toUnits=(s,d)=>{s=String(s).trim().replace(',','.');if(!/^\d*\.?\d*$/.test(s)||s===''||s==='.')return null;const [i,f='']=s.split('.');return BigInt(i||'0')*10n**BigInt(d)+BigInt((f+'0'.repeat(d)).slice(0,d)||'0')};
const fromUnits=(v,d,dp=6)=>{const n=Number(v)/10**d;if(!isFinite(n))return '—';if(n===0)return '0';if(n>=1e6)return n.toLocaleString('en-US',{maximumFractionDigits:0});if(n>=1)return n.toLocaleString('en-US',{maximumFractionDigits:Math.min(dp,4)});return n.toPrecision(4)};
const fromRaw=(v,d)=>{const s=v.toString().padStart(d+1,'0');const i=s.slice(0,s.length-d),f=s.slice(s.length-d).replace(/0+$/,'').slice(0,8);return f?i+'.'+f:i};
/* ---------- rpc ---------- */
const rpc=(m,p)=>E().rpc(m,p);
const call=(to,data,from)=>rpc('eth_call',[from?{from,to,data}:{to,data},'latest']);
const ERRS={'8b063d73':'Price moved more than your slippage. Try again or raise slippage.','71c4efed':'Price moved more than your slippage. Try again or raise slippage.',
  'bfb22adf':'Transaction deadline passed. Try again.','5bf6f916':'Transaction deadline passed. Try again.','d81b2f2e':'Permit2 approval expired. Approve again.','f96fb071':'Permit2 allowance too low. Approve again.',
  'fb8f41b2':'The curve is not allowed to move this many tokens yet. Approve again.','e450d38c':'Not enough tokens in your wallet.','4e487b71':'The curve cannot pay out that much ETH right now. Sell a smaller amount.'};
function niceErr(e){if(!e)return 'Unknown error';if(e.code===4001||/reject|denied/i.test(e.message||''))return 'You rejected the request in your wallet.';
  const d=String((e.rpc&&e.rpc.data)||e.data?.data||e.data||'');const k=Object.keys(ERRS).find(s=>d.includes(s)||String(e.message).includes(s));if(k)return ERRS[k];
  if(/insufficient funds/i.test(e.message||''))return 'Not enough ETH for this trade plus gas.';return (e.message||String(e)).slice(0,160)}
/* ---------- wallet ---------- */
const eth=()=>window.ethereum;
let account=null;
async function connect(){if(!eth())throw new Error('No EVM wallet found. Install MetaMask or Rabby.');const [a]=await eth().request({method:'eth_requestAccounts'});account=a;await ensureChain();return a}
async function ensureChain(){const c=await eth().request({method:'eth_chainId'});if(c===CHAIN_HEX)return;
  try{await eth().request({method:'wallet_switchEthereumChain',params:[{chainId:CHAIN_HEX}]})}
  catch(e){if(e&&(e.code===4902||e.data?.originalError?.code===4902))await eth().request({method:'wallet_addEthereumChain',params:[{chainId:CHAIN_HEX,chainName:'Robinhood Chain',nativeCurrency:{name:'Ether',symbol:'ETH',decimals:18},rpcUrls:[RPC],blockExplorerUrls:[EXP]}]});else throw e}
  const c2=await eth().request({method:'eth_chainId'});if(c2!==CHAIN_HEX)throw new Error('Switch your wallet to Robinhood Chain (chain 4663) to trade.')}
async function waitTx(hash,label){note(`${label}: sent, waiting for confirmation… <a href="${EXP}/tx/${esc(hash)}" target="_blank" rel="noopener">view</a>`);
  for(let i=0;i<120;i++){await new Promise(z=>setTimeout(z,1000));const r=await rpc('eth_getTransactionReceipt',[hash]).catch(()=>null);
    if(r){if(r.status==='0x1'){note(`${label}: confirmed. <a href="${EXP}/tx/${esc(hash)}" target="_blank" rel="noopener">view</a>`,'ok');return r}throw new Error(label+' failed on-chain')}}
  throw new Error(label+': not confirmed after 2 minutes. Check your wallet.')}
async function send(tx,label){await ensureChain();
  /* dry-run first so a doomed trade never asks for a signature */
  try{await rpc('eth_estimateGas',[{from:account,...tx}])}catch(e){throw new Error(niceErr(e))}
  const hash=await eth().request({method:'eth_sendTransaction',params:[{from:account,...tx}]});return waitTx(hash,label)}
/* ---------- token + venue ---------- */
let T=null; /* {ca,sym,dec,mode:'curve'|'pool',curve,key,hook,v3,poolId,verdict} */
const L=()=>({token:T.ca,curve:T.curve,graduated:T.mode==='pool',v3:!!T.v3,hook:T.hook,pairToken:ZERO});
async function quote(isBuy,amt){if(!T||!T.mode||amt<=0n)return 0n;return isBuy?E().quoteBuy(L(),amt,account||undefined):E().quoteSell(L(),amt,account||undefined)}
function swapCalldata(zeroForOne,amtIn,minOut){
  const k=T.key,cin=zeroForOne?k.c0:k.c1,cout=zeroForOne?k.c1:k.c0;
  const swap=W(0x20)+E().keyHex(k)+W(zeroForOne?1:0)+W(amtIn)+W(minOut)+W(0x120)+W(0);
  const input=encV4('060c0f',[swap,A(cin)+W(amtIn),A(cout)+W(minOut)]);
  const cmds=encBytes('10'),ins=encBytesArr([input]);
  return '0x3593564c'+W(0x60)+W(0x60+cmds.length/2)+W(Math.floor(Date.now()/1000)+300)+cmds+ins}
const balETH=async a=>BigInt(await rpc('eth_getBalance',[a,'latest']));
const balTok=async a=>u(await call(T.ca,'0x70a08231'+A(a)));
/* approvals: curve sells pull tokens with transferFrom (exact amount); pool sells go token -> Permit2 -> Universal Router (exact amount, 30 min) */
async function ensureApprovals(amt){
  if(T.mode==='curve'){const a=u(await call(T.ca,'0xdd62ed3e'+A(account)+A(T.curve)));
    if(a<amt){note('Approve exactly this amount of $'+esc(T.sym)+' for the Pons curve in your wallet…');await send({to:T.ca,data:'0x095ea7b3'+A(T.curve)+W(amt)},'Approve '+T.sym)}return}
  const C=E().C,UR=C.UNIVERSAL_ROUTER,P2=C.PERMIT2;
  const a1=u(await call(T.ca,'0xdd62ed3e'+A(account)+A(P2)));
  if(a1<amt){note('Step 1/2: approve $'+esc(T.sym)+' for Permit2 in your wallet…');await send({to:T.ca,data:'0x095ea7b3'+A(P2)+W(amt)},'Approve '+T.sym)}
  const p=await call(P2,'0x927da105'+A(account)+A(T.ca)+A(UR));const w=BigInt('0x'+(hx(p).slice(0,64)||'0'));const exp=BigInt('0x'+(hx(p).slice(64,128)||'0'));
  if(w<amt||exp<BigInt(Math.floor(Date.now()/1000)+60)){note('Step 2/2: allow the Uniswap router to move exactly this amount (30 min)…');
    await send({to:P2,data:'0x87517c45'+A(T.ca)+A(UR)+W(amt)+W(Math.floor(Date.now()/1000)+1800)},'Permit2 allowance')}}
function buyTx(amt,min){return T.mode==='curve'?{to:T.curve,data:'0x59a87bc1'+W(amt)+W(min)+A(account),value:'0x'+amt.toString(16)}
  :{to:E().C.UNIVERSAL_ROUTER,data:swapCalldata(true,amt,min),value:'0x'+amt.toString(16)}}
function sellTx(amt,min){return T.mode==='curve'?{to:T.curve,data:'0xd04c6983'+W(amt)+W(min)+A(account)}:{to:E().C.UNIVERSAL_ROUTER,data:swapCalldata(false,amt,min)}}
/* ---------- positions (stored on this device only) ---------- */
const PKEY=()=>account&&T?`omenPos:rh:${account.toLowerCase()}:${T.ca.toLowerCase()}`:null;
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
  if(!T){box.innerHTML=`<p style="color:var(--mute);margin:0">Scan a token first. Pons launches priced in ETH can be bought and sold here with your own wallet: Pons V3 and graduated V2 tokens in their locked Uniswap v4 pool, V2 tokens on their bonding curve.</p>`;return}
  if(!T.mode){box.innerHTML=`<p style="margin:0"><b>$${esc(T.sym)}</b> ${esc(T.why||'is not a Pons launch priced in ETH, so OMEN cannot route this trade.')}</p><p class="fine">You can trade it on the Uniswap app or the pool's own page${T.url?` (<a href="${esc(T.url)}" target="_blank" rel="noopener">DexScreener</a>)`:''}. Always check the contract address first.</p>`;return}
  const risky=/HIGH/.test(T.verdict||'');const venue=T.mode==='curve'?'Pons V2 bonding curve':T.v3?'Pons V3 · Uniswap v4 locked pool':'Uniswap v4 · locked pool';
  box.innerHTML=`<div class="tgrid"><div>
    <div class="row" style="margin-top:0;justify-content:space-between"><div class="seg"><button id="tdBuy" class="${side==='buy'?'on':''}">Buy</button><button id="tdSell" class="sell ${side==='sell'?'on':''}">Sell</button></div>
      <span class="mono" style="color:var(--dim);font-size:12px">$${esc(T.sym)} / ETH · ${esc(venue)}${T.feeTxt?' · '+esc(T.feeTxt):''}</span></div>
    <div class="amt"><input id="tdAmt" inputmode="decimal" placeholder="0.0" autocomplete="off"><b>${side==='buy'?'ETH':esc(T.sym)}</b></div>
    <div class="row"><button class="chip" data-pct="25">25%</button><button class="chip" data-pct="50">50%</button><button class="chip" data-pct="100">MAX</button>
      </div><div class="row"><span class="mono" style="font-size:12px;color:var(--dim)">Slippage</span>${[1,3,5,10].map(v=>`<button class="chip ${slip===v?'on':''}" data-slip="${v}">${v}%</button>`).join('')}</div>
    <div class="kv" id="tdQuote"><span>You receive</span><span>—</span></div>
    ${risky?`<label class="warn" style="display:block"><input type="checkbox" id="tdRisk" style="width:auto;height:auto;margin-right:8px">OMEN rated this token <b>${esc(T.verdict)}</b>. I understand I can lose everything.</label>`:''}
    <button class="btn primary go ${side==='sell'?'sell':''}" id="tdGo">${account?(side==='buy'?'Buy $'+esc(T.sym):'Sell $'+esc(T.sym)):'Connect wallet'}</button>
    <div class="status" id="tdNote"></div>
  </div><div>
    <div class="kv" style="margin-top:0"><span>Wallet</span><span>${account?`<a href="${EXP}/address/${esc(account)}" target="_blank" rel="noopener">${esc(short(account))}</a>`:'Not connected'}</span>
      <span>ETH balance</span><span id="tdBalH">—</span><span>$${esc(T.sym)} balance</span><span id="tdBalT">—</span></div>
    <p class="fine">Pay with ETH on Robinhood Chain (chain 4663). Funds never leave your wallet until you sign a trade.</p>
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
    if(side==='buy'){let h=await balETH(account);h=h>GAS_RESERVE?h-GAS_RESERVE:0n;$('tdAmt').value=fromRaw(h*p/100n,18)}else{const t=await balTok(account);$('tdAmt').value=fromRaw(t*p/100n,T.dec)}updQuote()});
  $('tdAmt').oninput=()=>{clearTimeout(window.__tdq);window.__tdq=setTimeout(updQuote,350)};
  $('tdGo').onclick=go;$('tdArm').onclick=arm;$('tdStop').onclick=()=>{const p=loadPos();if(p){p.armed=false;savePos(p)}stopWatch();setWatch('off')};
  $('tdSetEntry').onclick=setEntryNow;['tdSL','tdTP'].forEach(id=>$(id).onchange=()=>{const p=loadPos();if(p){p.sl=+$('tdSL').value||0;p.tp=+$('tdTP').value||0;savePos(p)}})}
async function refreshBalances(){if(!account||!T||!T.mode)return;try{const [h,t]=await Promise.all([balETH(account),balTok(account)]);if($('tdBalH'))$('tdBalH').textContent=fromUnits(h,18)+' ETH';if($('tdBalT'))$('tdBalT').textContent=fromUnits(t,T.dec)}catch(e){}}
async function updQuote(){const el=$('tdQuote');if(!el||!T||!T.mode)return;const amt=toUnits($('tdAmt').value,side==='buy'?18:T.dec);
  if(!amt){el.innerHTML='<span>You receive</span><span>—</span>';lastQuote=null;return}
  el.innerHTML='<span>You receive</span><span>quoting…</span>';
  try{const out=await quote(side==='buy',amt);const min=out*BigInt(Math.round((100-slip)*100))/10000n;lastQuote={side,amt,out,min};
    const outDec=side==='buy'?T.dec:18,sym=side==='buy'?'$'+T.sym:'ETH';
    let snipe='';if(side==='buy'&&(T.mode==='curve'||T.v3)){try{const bps=Number(u(T.v3?await call(T.hook,'0xea5fd183'+T.poolId.slice(2)+W(1)):await call(T.curve,'0xd7e1ef39'+A(account||'0x00000000000000000000000000000000000b0b0b'))));if(bps>0)snipe=`<span>Snipe tax now</span><span style="color:var(--crimson)">${(bps/100).toFixed(2)}% · wait a few seconds</span>`}catch(e){}}
    el.innerHTML=`<span>You receive (est.)</span><span>${fromUnits(out,outDec)} ${esc(sym)}</span><span>Minimum after ${slip}% slippage</span><span>${fromUnits(min,outDec)} ${esc(sym)}</span>`+(T.feeTxt?`<span>Fees included</span><span>${esc(T.feeTxt)}</span>`:'')+snipe}
  catch(e){lastQuote=null;el.innerHTML=`<span>Quote</span><span style="color:var(--crimson)">${esc(niceErr(e))}</span>`}}
async function go(){if(busyT)return;
  try{busyT=true;$('tdGo').disabled=true;
    if(!account){await connect();render();return}
    if($('tdRisk')&&!$('tdRisk').checked)throw new Error('Tick the risk box first: OMEN rated this token '+T.verdict+'.');
    await updQuote();const q=lastQuote;if(!q||q.out<=0n)throw new Error('Enter an amount first.');
    if(side==='buy'){const before=await balTok(account);
      await send(buyTx(q.amt,q.min),'Buy $'+T.sym);
      const after=await balTok(account);const got=after>before?after-before:q.out;
      const p=loadPos()||{cost:'0',tokens:'0'};p.cost=(BigInt(p.cost)+q.amt).toString();p.tokens=(BigInt(p.tokens)+got).toString();p.sl=+$('tdSL').value||0;p.tp=+$('tdTP').value||0;p.ts=Date.now();savePos(p);
      note(`Bought ${fromUnits(got,T.dec)} $${esc(T.sym)}. Press <b>Watch SL/TP</b> to protect it.`,'ok')}
    else{await ensureApprovals(q.amt);await updQuote();const q2=lastQuote||q;
      await send(sellTx(q2.amt,q2.min),'Sell $'+T.sym);
      const p=loadPos();if(p){const t=BigInt(p.tokens);if(q2.amt>=t)savePos(null);else{const left=t-q2.amt;p.cost=(BigInt(p.cost)*left/t).toString();p.tokens=left.toString();savePos(p)}}}
    refreshBalances();restorePos()}
  catch(e){note(esc(niceErr(e)),'err')}
  finally{busyT=false;if($('tdGo'))$('tdGo').disabled=false}}
function setWatch(t,cls){const el=$('tdWatchState');if(el){el.textContent=t;el.style.color=cls==='on'?'var(--sage)':cls==='hit'?'var(--amber)':'var(--dim)'}}
function restorePos(){const p=account&&T&&T.mode?loadPos():null;if(!$('tdPos'))return;
  if(!p){$('tdPos').textContent='—';$('tdEntry').textContent='—';$('tdVal').textContent='—';$('tdPnl').textContent='—';stopWatch();setWatch('off');return}
  $('tdPos').textContent=fromUnits(BigInt(p.tokens),T.dec)+' $'+T.sym;$('tdEntry').textContent=fromUnits(BigInt(p.cost),18)+' ETH';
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
function startWatch(){stopWatch();setWatch('watching','on');tick();watchTimer=setInterval(tick,5000)}
function stopWatch(){if(watchTimer)clearInterval(watchTimer);watchTimer=null}
async function tick(once){const p=loadPos();if(!p||!T||!T.mode)return;try{
  const v=await quote(false,BigInt(p.tokens));const cost=BigInt(p.cost);if(cost<=0n)return;
  const pnl=(Number(v)/Number(cost)-1)*100;$('tdVal').textContent=fromUnits(v,18)+' ETH';const el=$('tdPnl');el.textContent=(pnl>=0?'+':'')+pnl.toFixed(2)+'%';el.style.color=pnl>=0?'var(--sage)':'var(--crimson)';
  if(once||!p.armed||fired)return;
  const hitSL=p.sl>0&&pnl<=-p.sl,hitTP=p.tp>0&&pnl>=p.tp;
  if(hitSL||hitTP){fired=true;const why=hitSL?`Stop loss hit (${pnl.toFixed(1)}% ≤ −${p.sl}%)`:`Take profit hit (+${pnl.toFixed(1)}% ≥ ${p.tp}%)`;setWatch(hitSL?'stop loss hit':'take profit hit','hit');
    alertUser(why);note(esc(why)+'. Confirm the sell in your wallet.','err');
    try{side='sell';const amt=BigInt(p.tokens);const out=await quote(false,amt);const min=out*BigInt(Math.round((100-Math.max(slip,3))*100))/10000n;
      await ensureApprovals(amt);await send(sellTx(amt,min),'Auto-exit $'+T.sym);savePos(null);stopWatch();setWatch('closed');refreshBalances();restorePos()}
    catch(e){fired=false;note(esc(why)+': '+esc(niceErr(e))+' Watching again.','err')}}}
  catch(e){}}
function alertUser(msg){try{document.title='⚠ '+msg+' · OMEN'}catch(e){}
  try{if(window.Notification&&Notification.permission==='granted')new Notification('OMEN · $'+T.sym,{body:msg+'. Confirm the sell in your wallet.'})}catch(e){}
  try{const c=new (window.AudioContext||window.webkitAudioContext)();const o=c.createOscillator(),g=c.createGain();o.connect(g);g.connect(c.destination);o.frequency.value=880;g.gain.value=.08;o.start();setTimeout(()=>{o.stop();c.close()},600)}catch(e){}}
/* ---------- wiring to the scanner ---------- */
function onScan(d){stopWatch();fired=false;
  if(!d||!d.rep){T=null;render();return}
  const r=d.rep,p=r.pons,best=r.market&&r.market.pairs&&r.market.pairs[0];
  T={ca:r.token.address,sym:r.token.symbol||'?',dec:r.token.decimals||18,verdict:r.verdict,url:best?best.url:null,mode:null};
  if(p&&p.native&&p.v3){T.mode='pool';T.v3=true;T.hook=E().C.HOOK3;T.curve=null;T.key=E().poolKey(r.token.address,ZERO,T.hook);T.poolId=p.poolId;
    T.feeTxt=`${(p.feeBps/100).toFixed(1)}% Pons fee${p.creatorTaxBps?' + '+(p.creatorTaxBps/100).toFixed(1)+'% creator tax':''}`}
  else if(p&&p.native){T.mode=p.graduated?'pool':'curve';T.v3=false;T.hook=E().C.HOOK;T.curve=p.curve;T.key=p.graduated?E().poolKey(r.token.address,ZERO,T.hook):null;
    T.feeTxt=p.graduated?'pool fee taken by the Pons hook':`${(p.feeBps/100).toFixed(1)}% fee${p.creatorTaxBps?' + '+(p.creatorTaxBps/100).toFixed(1)+'% creator tax':''}`}
  else if(p)T.why='is priced in a pair asset other than ETH. OMEN routes ETH-priced Pons launches only.';
  else T.why='is not a Pons launch, so OMEN does not route its trades.';
  side='buy';render()}
addEventListener('omen:scan',e=>onScan(e.detail));
if(eth()&&eth().on){eth().on('accountsChanged',a=>{account=a&&a[0]||null;render()});eth().on('chainChanged',()=>render())}
(async()=>{try{if(eth()){const a=await eth().request({method:'eth_accounts'});if(a&&a[0])account=a[0]}}catch(e){}render()})();
})();
