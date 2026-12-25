'use strict';
(() => {
 const q=s=>document.querySelector(s), repo='https://api.github.com/repos/olaojo15/economic-pulse-data', key='economic-pulse:encrypted-token:v1';
 const files=['data.json','refresh.json','geography.json','gazette.json','historical.json','briefing.json'];
 let session='', busy=false;
 const enc=new TextEncoder(), dec=new TextDecoder(), b64=a=>btoa(String.fromCharCode(...a)), bytes=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
 const derive=async(pass,salt)=>crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:600000,hash:'SHA-256'},await crypto.subtle.importKey('raw',enc.encode(pass),'PBKDF2',false,['deriveKey']),{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
 async function save(token,pass){
  const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12)),k=await derive(pass,salt);
  const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv},k,enc.encode(token));
  localStorage.setItem(key,JSON.stringify({v:1,salt:b64(salt),iv:b64(iv),ct:b64(new Uint8Array(ciphertext))}));
 }
 async function read(pass){
  const v=JSON.parse(localStorage.getItem(key));if(v.v!==1)throw Error('Unsupported vault');
  return dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes(v.iv)},await derive(pass,bytes(v.salt)),bytes(v.ct)));
 }
 function mode(){let found=false;try{found=!!localStorage.getItem(key)}catch{}q('#connect-form').hidden=found;q('#vault-form').hidden=!found;}
 function status(s){q('#gate-status').textContent=s;}
 async function request(path,token){
  const r=await fetch(repo+path,{headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'},cache:'no-store',redirect:'error',credentials:'omit',referrerPolicy:'no-referrer'});
  if(!r.ok)throw Error(r.status===401||r.status===403||r.status===404?'GitHub access denied. Check the token, repository selection and read-only Contents permission.':'GitHub request failed ('+r.status+'). Try again later.');
  return r.json();
 }
 async function snapshot(token){
  const ref=await request('/git/ref/heads/main',token),sha=ref?.object?.sha;
  if(!/^[0-9a-f]{40}$/.test(sha))throw Error('Invalid source commit.');
  const pairs=await Promise.all(files.map(async f=>{
   const obj=await request('/contents/dist/'+f+'?ref='+sha,token);
   if(obj.encoding!=='base64'||typeof obj.content!=='string')throw Error('Unsupported data file: '+f);
   const value=JSON.parse(dec.decode(bytes(obj.content.replace(/\s/g,''))));
   if(f==='data.json'? !Array.isArray(value?.industries)||!value.industries.length : value?.schemaVersion!==1)throw Error('Invalid data file: '+f);
   return [f,value];
  }));
  return {data:Object.fromEntries(pairs),sha};
 }
 async function unlock(token,pass=''){
  if(busy)return;busy=true;status('Loading the latest validated snapshot…');
  try{
   if(!token.startsWith('github_pat_'))throw Error('Use a fine-grained GitHub personal access token.');
   if(pass&&pass.length<12)throw Error('Choose a passphrase of at least 12 characters.');
   const s=await snapshot(token);
   activateSnapshot(s.data,s.sha);
   if(pass)try{await save(token,pass)}catch{alert('The data loaded, but this browser could not save the encrypted vault. The token will remain session-only.');}
   session=token;q('#token').value='';q('#passphrase').value='';q('#vault-pass').value='';q('#gate').hidden=true;q('.shell').hidden=false;requestAnimationFrame(()=>render());
  }catch(e){status(e.message==='Failed to fetch'?'Could not reach GitHub. Check your connection and try again.':e.message); }
  finally{busy=false;}
 }
 q('#remember').addEventListener('change',()=>{q('#pass-wrap').hidden=!q('#remember').checked;q('#passphrase').required=q('#remember').checked;});
 q('#connect-form').addEventListener('submit',e=>{e.preventDefault();unlock(q('#token').value.trim(),q('#remember').checked?q('#passphrase').value:'');});
 q('#vault-form').addEventListener('submit',async e=>{e.preventDefault();if(busy)return;try{const token=await read(q('#vault-pass').value);await unlock(token)}catch{status('Could not unlock the saved token. Check the passphrase or forget the vault.');}});
 q('#forget').addEventListener('click',()=>{try{localStorage.removeItem(key)}catch{}q('#vault-pass').value='';mode();status('Saved token removed.');});
 q('#lock-data').addEventListener('click',()=>{session='';location.reload();});
 q('#refresh-data').addEventListener('click',async()=>{if(busy||!session)return;busy=true;const b=q('#refresh-data');b.disabled=true;b.textContent='Refreshing…';try{const s=await snapshot(session);activateSnapshot(s.data,s.sha);b.textContent='Updated';}catch{alert('Refresh failed. The previous validated snapshot remains displayed.');b.textContent='Refresh failed';}finally{busy=false;b.disabled=false;setTimeout(()=>b.textContent='Refresh',2000)}});
 mode();
})();
