const {test}=require('node:test');
const assert=require('node:assert/strict');
require('reflect-metadata');
require('dotenv/config');
const {CsrfService,csrfCookieName}=require('../dist/auth/csrf.service');
const {config}=require('../dist/config');
const service=new CsrfService();
function req(cookies={},token){return {cookies,get:name=>name==='X-CSRF-Token'?token:undefined};}
function issue(cookies={}) {
 const writes=[];
 const response={cookie:(name,value,options)=>writes.push({name,value,options})};
 const result=service.issue(req(cookies),response);
 const combined={...cookies};for(const item of writes)combined[item.name]=item.value;
 return {...result,cookies:combined,writes};
}
test('CSRF tokens are random, session-bound and independently verifiable',()=>{
 const a=issue();const b=issue(a.cookies);
 assert.notEqual(a.csrfToken,b.csrfToken);
 assert.equal(b.writes.length,0);
 assert.equal(service.verify(req(a.cookies,a.csrfToken)),true);
 assert.equal(service.verify(req(a.cookies,b.csrfToken)),true);
 assert.equal(a.writes[0].options.httpOnly,true);
 assert.equal(a.writes[0].options.path,'/');
 assert.equal(a.writes[0].options.secure,config.secure);
 assert.equal(a.writes[0].options.domain,undefined);
});
test('missing cookies, fixed markers and altered signatures or payloads fail closed',()=>{
 const a=issue();
 for(const token of [undefined,'1','v1.bad','a'.repeat(1000),a.csrfToken.slice(0,-2)+'xx',a.csrfToken.replace('v1.','v2.')])assert.equal(service.verify(req(a.cookies,token)),false);
 assert.equal(service.verify(req({},a.csrfToken)),false);
 assert.equal(service.verify(req(issue().cookies,a.csrfToken)),false);
});
test('token binds the authentication cookie as well as the random CSRF cookie',()=>{
 const a=issue({[config.cookieName]:'session-a'});
 assert.equal(service.verify(req(a.cookies,a.csrfToken)),true);
 assert.equal(service.verify(req({...a.cookies,[config.cookieName]:'session-b'},a.csrfToken)),false);
 const anonymous={...a.cookies};delete anonymous[config.cookieName];
 assert.equal(service.verify(req(anonymous,a.csrfToken)),false);
});
test('validly signed tokens expire and rotated seed cookies invalidate previous tokens',()=>{
 const a=issue();const original=Date.now;
 try {Date.now=()=>Date.parse(a.expiresAt);assert.equal(service.verify(req(a.cookies,a.csrfToken)),false);}finally{Date.now=original;}
 let rotated;service.rotate({cookie:(name,value)=>{rotated=value;}});
 assert.equal(service.verify(req({...a.cookies,[csrfCookieName]:rotated},a.csrfToken)),false);
});
