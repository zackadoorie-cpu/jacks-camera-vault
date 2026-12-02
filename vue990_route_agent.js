'use strict';
// Vue990 read-only hook: do not log UID, VUID, credentials, parameters,
// socket information, addresses, or raw SDK strings.
(function () {
 const counts={}; let installed=false;
 const allowed={
  ready:['hooks-installed'],
  primary:['V1/PPCS candidate','V2/XQP2P candidate','V3/HLP2P candidate','V4/VEEPAI candidate','unreadable'],
  secondary:['present-17-byte-ID'],
  call:['client-set-vuid','jni-create','jni-login','jni-connect-126','jni-connect-121','jni-connect-other'],
  transport:['PPCS_ConnectByServer called','HLP2P_ConnectByServer called','XQP2P_ConnectByServer called'],
  status:['no-usable-export']
 };
 function emit(kind,value){
  if(!allowed[kind] || allowed[kind].indexOf(value)<0)return;
  const key=kind+':'+value;
  if((counts[key]||0)>=3)return;
  counts[key]=(counts[key]||0)+1;
  send({kind:kind,value:value});
 }
 function safeID(ptr){
  try {
   if(!ptr || ptr.isNull())return null;
   const value=ptr.readUtf8String(80);
   if(!value||value.length<4||value.length>79||!/^[A-Za-z0-9_-]+$/.test(value))return null;
   return value;
  }catch(e){return null;}
 }
 function family(v) {
  if(!v)return 'unreadable';
  const prefix=v.slice(0,4);
  if(['VSTF','QHSV','VSTD','ISRP'].includes(prefix))return 'V2/XQP2P candidate';
  if(prefix==='VPHW')return 'V3/HLP2P candidate';
  if(['VPTK','VPGG','TEGG','TEST'].includes(prefix))return 'V4/VEEPAI candidate';
  if((v.match(/[0-9]/g)||[]).length===8)return 'V4/VEEPAI candidate';
  return 'V1/PPCS candidate';
 }
 function hook(m,name,onEnter){
  try{
   const p=m.findExportByName(name);
   if(p){Interceptor.attach(p,{onEnter:onEnter});return 1;}
  }catch(e){}
  return 0;
 }
 function install(){
  if(installed)return;
  const m=Process.findModuleByName('libOKSMARTPPCS.so');
  if(!m)return;
  let hooked=0;
  hooked+=hook(m,'client_create',function(a){
   emit('primary',family(safeID(a[0])));
   const s=safeID(a[1]);
   if(s && s.length===17)emit('secondary','present-17-byte-ID');
  });
  hooked+=hook(m,'client_setvuid',function(){emit('call','client-set-vuid');});
  hooked+=hook(m,'Java_com_vstarcam_JNIApi_clientSetVuid',function(){emit('call','client-set-vuid');});
  hooked+=hook(m,'Java_com_vstarcam_JNIApi_create',function(){emit('call','jni-create');});
  hooked+=hook(m,'Java_com_vstarcam_JNIApi_login',function(){emit('call','jni-login');});
  hooked+=hook(m,'Java_com_vstarcam_JNIApi_connect',function(a){
   try {
    const v=a[3].toInt32();
    emit('call',v===126?'jni-connect-126':v===121?'jni-connect-121':'jni-connect-other');
   }catch(e){}
  });
  ['PPCS_ConnectByServer','HLP2P_ConnectByServer','XQP2P_ConnectByServer'].forEach(function(name){
   hooked+=hook(m,name,function(){emit('transport',name+' called');});
  });
  if(hooked===0){emit('status','no-usable-export');return;}
  installed=true;
  emit('ready','hooks-installed');
 }
 install();
 setInterval(install,500);
})();
