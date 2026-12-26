'use strict';
(() => {
 const q=s=>document.querySelector(s), repo='https://api.github.com/repos/olaojo15/economic-pulse-data', key='economic-pulse:encrypted-token:v1', trustKey='economic-pulse:trusted-device:v2';
 const files=['data.json','refresh.json','geography.json','gazette.json','historical.json','briefing.json'];
 let session='', busy=false, trusted=false;
 const enc=new TextEncoder(), dec=new TextDecoder(), b64=a=>btoa(String.fromCharCode(...a)), bytes=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
 const derive=async(pass,salt)=>crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:600000,hash:'SHA-256'},await crypto.subtle.importKey('raw',enc.encode(pass),'PBKDF2',false,['deriveKey']),{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
 const validPin=pass=>/^[0-9]{8}$/.test(pass);
 function vault(){const raw=localStorage.getItem(key);if(!raw)return null;const v=JSON.parse(raw);if(v.v!==1||!v.salt||!v.iv||!v.ct)throw Error('Saved connection is unreadable. Reconnect this device.');return v;}
 async function save(token,pass){
  const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12)),k=await derive(pass,salt);
  const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv},k,enc.encode(token));
  const v={v:1,digits:8,salt:b64(salt),iv:b64(iv),ct:b64(new Uint8Array(ciphertext))};
  localStorage.setItem(key,JSON.stringify(v));return {v,k};
 }
 async function decrypt(v,k){return dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes(v.iv)},k,bytes(v.ct)));}
 function deviceKey(op,value){
  return new Promise((resolve,reject)=>{
   const open=indexedDB.open('economic-pulse-device-key-v2',1);
   open.onupgradeneeded=()=>{open.result.createObjectStore('keys');};
   open.onerror=()=>reject(open.error);
   open.onblocked=()=>reject(Error('Device storage blocked.'));
   open.onsuccess=()=>{
    const db=open.result;let result;
    try{const tx=db.transaction('keys',op==='get'?'readonly':'readwrite'),s=tx.objectStore('keys');
     const req=op==='get'?s.get('trusted'):op==='put'?s.put(value,'trusted'):s.delete('trusted');
     req.onsuccess=()=>{result=req.result;};
     tx.oncomplete=()=>{db.close();resolve(result);};
     tx.onerror=()=>{db.close();reject(tx.error||Error('Device storage unavailable.'));};
     tx.onabort=()=>{db.close();reject(tx.error||Error('Device storage unavailable.'));};
    }catch(e){db.close();reject(e);}
   };
  });
 }
 async function stopTrust(){trusted=false;try{localStorage.removeItem(trustKey)}catch{}try{await deviceKey('delete')}catch{}}
 async function remember(v,k){
  try{await deviceKey('put',{salt:v.salt,k});localStorage.setItem(trustKey,v.salt);trusted=true;return true;}
  catch{await stopTrust();return false;}
 }
 function mode(){
  let found=false,v=null;try{found=!!localStorage.getItem(key);if(found)v=vault();}catch{}
  q('#connect-form').hidden=found;q('#vault-form').hidden=!found;q('#setup-help').hidden=found;
  q('#gate-heading').textContent=found?'Welcome back':'Set up Economic Pulse';
  q('#gate-intro').textContent=found?'Enter the passcode you created on this device.':'Your data stays in your private GitHub repository. Set up this device once using a read-only GitHub token and an eight-digit passcode of your choice.';
  if(v?.digits===8){q('#vault-pass').inputMode='numeric';q('#vault-pass').maxLength=8;}
  else{q('#vault-pass').inputMode='text';q('#vault-pass').removeAttribute('maxlength');}
 }
 function status(s){q('#gate-status').textContent=s;}
 function working(on){busy=on;q('#connect-form button[type=submit]').disabled=on;q('#vault-form button[type=submit]').disabled=on;q('#forget').disabled=on;}
  async function request(path,token){
  const r=await fetch(repo+path,{headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'},cache:'no-store',redirect:'error',credentials:'omit',referrerPolicy:'no-referrer'});
  if(!r.ok)throw Error(r.status===401||r.status===403||r.status===404?'GitHub access denied ('+r.status+'). Check the token, repository selection and read-only Contents permission.':'GitHub request failed ('+r.status+'). Try again later.');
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

 function tokenCheck(token){if(!token.startsWith('github_pat_'))throw Error('Use a fine-grained GitHub personal access token, not your Companies House key.');}
 async function load(token){tokenCheck(token);status('Loading your private data…');const s=await snapshot(token);activateSnapshot(s.data,s.sha);}
 function show(token){
  session=token;for(const id of ['token','new-pin','confirm-pin','vault-pass'])q('#'+id).value='';
  q('#gate').hidden=true;q('.shell').hidden=false;requestAnimationFrame(()=>render());
 }
 function errorMessage(e){return e.message==='Failed to fetch'?'Could not reach GitHub. Check your internet connection and try again.':e.message||'Could not unlock Economic Pulse.';}
 q('#connect-form').addEventListener('submit',async e=>{
  e.preventDefault();if(busy)return;const token=q('#token').value.trim(),pin=q('#new-pin').value;
  if(!validPin(pin)){status('Choose exactly eight digits.');return;}
  if(pin!==q('#confirm-pin').value){status('The passcodes do not match.');return;}
  working(true);
  try{
   await load(token);
   const {v,k}=await save(token,pin);
   if(q('#remember').checked&&!await remember(v,k))alert('This browser could not keep Economic Pulse unlocked. Your passcode still works.');
   show(token);
  }catch(err){status(errorMessage(err));}finally{working(false);}
 });
 q('#vault-form').addEventListener('submit',async e=>{
  e.preventDefault();if(busy)return;working(true);
  try{
   const v=vault(),pin=q('#vault-pass').value;if(!v)throw Error('Reconnect this device.');
   if(v.digits===8&&!validPin(pin))throw Error('Enter your eight-digit passcode.');
   const k=await derive(pin,bytes(v.salt));let token;
   try{token=await decrypt(v,k);}catch{throw Error('Incorrect passcode. Try again or reconnect this device.');}
   await load(token);
   if(q('#remember-existing').checked){if(!await remember(v,k))alert('This browser could not keep Economic Pulse unlocked. Your passcode still works.');}else await stopTrust();
   show(token);
  }catch(err){status(errorMessage(err));}finally{working(false);}
 });
 q('#forget').addEventListener('click',async()=>{
  if(busy||!confirm('Remove the saved connection from this device? You will need your GitHub token to set it up again.'))return;
  working(true);await stopTrust();try{localStorage.removeItem(key);mode();q('#vault-pass').value='';status('Ready to set up this device again.');}catch{status('Could not remove the saved connection.');}finally{working(false);}
 });
 q('#lock-data').addEventListener('click',async()=>{
  session='';q('.shell').hidden=true;q('#content').replaceChildren();q('#gate').hidden=false;await stopTrust();location.reload();
 });
 q('#refresh-data').addEventListener('click',async()=>{if(busy||!session)return;busy=true;const b=q('#refresh-data');b.disabled=true;b.textContent='Refreshing…';try{const s=await snapshot(session);if(session)activateSnapshot(s.data,s.sha);b.textContent='Updated';}catch{alert('Refresh failed. The previous validated snapshot remains displayed.');b.textContent='Refresh failed';}finally{busy=false;b.disabled=false;setTimeout(()=>b.textContent='Refresh',2000)}});
 window.addEventListener('storage',e=>{if(session&&(e.key===key||e.key===null||(trusted&&e.key===trustKey&&!e.newValue))){session='';location.reload();}});
 async function restore(){
  try{const v=vault();if(!v||localStorage.getItem(trustKey)!==v.salt)return;
   working(true);const record=await deviceKey('get');if(record?.salt!==v.salt||!record.k)throw Error('Device key not found.');
   const token=await decrypt(v,record.k);await load(token);trusted=true;show(token);
  }catch{await stopTrust();status('Automatic unlock is unavailable. Enter your passcode to reconnect.');}
  finally{working(false);}
 }
 mode();restore();
})();
