/* BelanQora aggregate analytics. No cookies, identifiers, URL parameters or referrers. */
(() => {
 if(navigator.doNotTrack==="1"||navigator.globalPrivacyControl===true||document.visibilityState==="prerender")return;
 const paths={"/":"home","/index.html":"home","/express.html":"express","/solutions.html":"solutions","/portfolio.html":"portfolio","/qoraflow/":"qoraflow","/qoraflow/index.html":"qoraflow","/qoraflow/enterprise.html":"enterprise"};
 const page=paths[location.pathname];if(!page)return;
 const day=new Intl.DateTimeFormat("en-CA",{timeZone:"America/New_York",year:"numeric",month:"2-digit",day:"2-digit"}).format(new Date());const k="bq-session-day";
 let session=false;try{session=sessionStorage.getItem(k)!==day;}catch{}
 fetch("https://ycfzgiiijspvccqrbghm.supabase.co/functions/v1/bq-public-traffic",{method:"POST",headers:{"Content-Type":"text/plain;charset=UTF-8"},body:JSON.stringify({page,session}),credentials:"omit",referrerPolicy:"no-referrer",keepalive:true}).then(r=>{if(r.ok&&session)try{sessionStorage.setItem(k,day)}catch{}}).catch(()=>{});
})();