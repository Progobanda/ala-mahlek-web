// The account-deletion page's client. She proves her email by a code, confirms, and the page asks the server's one
// door (the service api) for the deletion in the contract's shape; then it follows the deletion by its receipt.
// No storage, cookies, URL tokens, automatic refresh or account creation.
export const PROJECT_URL='https://xuvauuqagquaigulgjkg.supabase.co';
/** The contract the server speaks (server/contracts/contracts.ts), and this page's name in the server's log. */
export const CONTRACT=1;
const APP='web-delete',API='/functions/v1/api',RECEIPT=/^[0-9a-f]{64}$/;
export class AccountError extends Error{constructor(code){super(code);this.code=code;}}
export function normalizeCode(value){return String(value).replace(/[٠-٩]/g,d=>String('٠١٢٣٤٥٦٧٨٩'.indexOf(d))).replace(/[۰-۹]/g,d=>String('۰۱۲۳۴۵۶۷۸۹'.indexOf(d))).replace(/[\s-]/g,'');}
/** The receipt of one deletion: 64 characters made here, the only thing that later tells where it stands. */
function newReceipt(){const bytes=new Uint8Array(32);crypto.getRandomValues(bytes);return Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');}

export function createDeletionClient({url,key,codeLength=8,fetcher=fetch,now=()=>Date.now()}){
 if(url!==PROJECT_URL||!String(key).startsWith('sb_publishable_')||!Number.isInteger(codeLength)||codeLength<6||codeLength>10)throw new AccountError('not_configured');
 let accessToken='',identity=null,pendingEmail='',epoch=0,busy=false,controller=null;
 const reset=()=>{epoch++;accessToken='';identity=null;pendingEmail='';controller?.abort();};
 async function run(fn){
  if(busy)throw new AccountError('request_pending');
  busy=true;const current=epoch;controller=new AbortController();const timer=setTimeout(()=>controller?.abort(),20000);
  const assertCurrent=()=>{if(current!==epoch)throw new AccountError('request_cancelled');};
  try{return await fn(assertCurrent,controller.signal);}finally{clearTimeout(timer);controller=null;busy=false;}
 }
 /** One request and its answer, read up to 32 KB as JSON. */
 async function exchange(path,{body,token='',signal,method='POST'}={}){
  let response;
  try{response=await fetcher(url+path,{method,headers:{apikey:key,...(body?{'Content-Type':'application/json'}:{}),...(token?{Authorization:'Bearer '+token}:{})},body:body?JSON.stringify(body):undefined,signal,credentials:'omit',cache:'no-store',redirect:'error',referrerPolicy:'no-referrer'});}
  catch{throw new AccountError('connection_failed');}
  try{
   const reader=response.body?.getReader();if(!reader)throw Error();
   let bytes=0,text='';const decoder=new TextDecoder();
   while(true){const part=await reader.read();if(part.done)break;bytes+=part.value.byteLength;if(bytes>32768){await reader.cancel();throw Error();}text+=decoder.decode(part.value,{stream:true});}
   text+=decoder.decode();
   return{response,data:text?JSON.parse(text):{}};
  }catch{throw new AccountError('invalid_response');}
 }
 /** The sign-in service: the code, its check, and who she is. */
 async function call(path,options){
  const{response,data}=await exchange(path,options);
  if(response.ok)return data;
  if(response.status===429)throw new AccountError('rate_limited');
  if(path==='/auth/v1/verify')throw new AccountError('invalid_code');
  if(path==='/auth/v1/otp')throw new AccountError('email_request_failed');
  throw new AccountError('unavailable');
 }
 /** One operation of the server's door. Its refusals keep their meaning; one this page does not know is 'refused'
  *  when the door itself answered, and 'unavailable' when something on the way did. */
 async function ask(op,input,{token='',signal}={}){
  const{response,data}=await exchange(API,{body:{contract:CONTRACT,app:APP,key:crypto.randomUUID(),op,input},token,signal});
  if(response.ok&&data?.ok===true&&data.data&&typeof data.data==='object')return data.data;
  const code=data?.ok===false&&typeof data.error?.code==='string'?data.error.code:'';
  if(response.status===429||code==='GTW.RATE.LIMITED')throw new AccountError('rate_limited');
  if(code==='ACC.REAUTH.REQUIRED')throw new AccountError('reauthentication_required');
  if(code==='GTW.AUTH.REQUIRED')throw new AccountError('authentication_required');
  if(code==='ACC.ACCOUNT.GONE')throw new AccountError('account_gone');
  throw new AccountError(code?'refused':'unavailable');
 }
 /** Where a deletion stands, by its receipt alone (her session is gone by then). */
 async function standing(receipt,signal){
  const status=(await ask('account.deletion',{receipt},{signal})).status;
  if(status!=='deleting'&&status!=='deleted'&&status!=='unknown')throw new AccountError('invalid_response');
  return status;
 }
 function checkUser(user,email,id){const age=now()-Date.parse(user?.last_sign_in_at??'');if(!user?.id||user.is_anonymous||String(user.email??'').toLowerCase()!==email||(id&&user.id!==id)||!Number.isFinite(age)||age< -60000||age>900000)throw new AccountError('reauthentication_required');return{id:user.id,email};}
 return{
  reset,
  async sendCode(value){
   if(busy)throw new AccountError('request_pending');
   const email=String(value).trim().toLowerCase();
   if(email.length>254||!/^\S[^\s@]*@[^\s@]+\.[^\s@]+$/.test(email)||email.indexOf('@')!==email.lastIndexOf('@'))throw new AccountError('invalid_email');
   reset();pendingEmail=email;
   return run(async(assertCurrent,signal)=>{await call('/auth/v1/otp',{body:{email,create_user:false},signal});assertCurrent();return{email};});
  },
  async verifyCode(value){
   const email=pendingEmail,code=normalizeCode(value);
   if(!email)throw new AccountError('send_code_first');
   if(!new RegExp(`^[0-9]{${codeLength}}$`).test(code))throw new AccountError('invalid_code');
   return run(async(assertCurrent,signal)=>{
    const session=await call('/auth/v1/verify',{body:{email,token:code,type:'email'},signal});assertCurrent();
    if(typeof session.access_token!=='string'||!session.access_token)throw new AccountError('invalid_response');
    const user=await call('/auth/v1/user',{method:'GET',token:session.access_token,signal});assertCurrent();
    identity=checkUser(user,email);accessToken=session.access_token;return{email:identity.email};
   });
  },
  /** {deleted:true}: the server says it is deleted. {deleted:false,receipt}: it began, and the receipt tells where it
   *  stands (null when it had begun before this page asked). Any failure ends this page's session: a new code first. */
  async deleteAccount(confirmed){
   if(confirmed!==true)throw new AccountError('confirmation_required');
   if(!identity||!accessToken)throw new AccountError('reauthentication_required');
   const expected={...identity},token=accessToken,receipt=newReceipt();
   return run(async(assertCurrent,signal)=>{
    let submitted=false;
    try{
     const user=await call('/auth/v1/user',{method:'GET',token,signal});assertCurrent();
     checkUser(user,expected.email,expected.id);submitted=true;
     let status,followed=receipt;
     try{status=(await ask('account.delete',{receipt},{token,signal})).status;}
     catch(error){
      // It began before this page asked (from her phone, or an earlier try): nothing more to ask for.
      if(error.code==='account_gone'){status='deleting';followed=null;}
      // No answer this page can rely on: the server tells by the receipt whether the deletion began. It says it did
      // not only after the door itself refused; an answer lost on the way may still be on its way there.
      else if(['refused','unavailable','connection_failed','invalid_response'].includes(error.code)){
       const seen=await standing(receipt,signal).catch(()=>null);
       if(seen==='unknown'&&error.code==='refused')throw new AccountError('account_deletion_failed');
       if(seen!=='deleting'&&seen!=='deleted')throw new AccountError('deletion_unconfirmed');
       status=seen;
      }else throw error;
     }
     assertCurrent();
     if(status!=='deleted'&&status!=='deleting')throw new AccountError('deletion_unconfirmed');
     accessToken='';identity=null;pendingEmail='';
     return status==='deleted'?{deleted:true}:{deleted:false,receipt:followed};
    }catch(error){
     accessToken='';identity=null;
     if(submitted&&error.code==='request_cancelled')throw new AccountError('deletion_unconfirmed');
     throw error;
    }
   });
  },
  /** 'deleting', 'deleted', or 'unknown' (no deletion with this receipt reached the server). */
  async deletionStatus(receipt){
   if(typeof receipt!=='string'||!RECEIPT.test(receipt))throw new AccountError('invalid_response');
   return run(async(assertCurrent,signal)=>{const status=await standing(receipt,signal);assertCurrent();return status;});
  },
 };
}
