const {test} = require("node:test");
const assert = require("node:assert/strict");
const {reserveChat} = require("../dist/chatRateLimit.js");
const {consumeApproval} = require("../dist/actionApprovals.js");
const {telegramActor} = require("../dist/tenantResolver.js");
const {canAdmin,requireChat} = require("../dist/rbac.js");
const {randomUUID} = require("node:crypto");

test("quota lease is user scoped; unknown Redis replies fail closed", async()=>{
  const commands=[];
  const release=await reserveChat("tenant","alice",true,async args=>{commands.push(args);return ":1"});
  release();
  assert.equal(commands[0][2],"3");
  assert.equal(commands[1][1],"sifi:chat:{tenant:alice}:streams");
  assert.equal(commands[1][2],commands[0].at(-1));
  assert.equal(await reserveChat("tenant","bob",true,async()=>":0"),null);
  await assert.rejects(reserveChat("tenant","bob",true,async()=>"-ERR"));
});

test("opaque credentials cannot administer or exceed chat scopes",()=>{
  const req={tenantId:randomUUID(),identity:{user_id:randomUUID(),role:"owner",provider:"opaque",scopes:["chat:read"]}};
  assert.equal(canAdmin(req),false);
  const res={status(n){this.code=n;return this},json(){}};
  requireChat({...req,method:"POST"},res,()=>assert.fail());
  assert.equal(res.code,403);
  let ok=false;
  requireChat({...req,method:"GET"},res,()=>{ok=true});
  assert.ok(ok);
});

test("caller flags never authorize, approval must match tenant and action",async()=>{
  const tenantId=randomUUID();
  process.env.SIFI_BRIDGE_TENANT_ID=tenantId;
  const req={tenantId,identity:{user_id:randomUUID(),provider:"dev",role:"owner"},
    body:{confirmed_destructive:true,human_override:true,editor_approved:true}};
  const db={query:async()=>assert.fail()};
  const action={action:"host.status",destructive:false,args:{}};
  assert.equal(await consumeApproval(db,req,action),null);
  req.body.approval_id=randomUUID();
  assert.equal(await consumeApproval(db,req,{...action,destructive:true}),null);
  assert.equal(await consumeApproval(db,{...req,tenantId:randomUUID()},action),null);
  assert.equal(await consumeApproval({query:async()=>({rows:[{approved:false}]})},req,action),null);
});

test("Telegram rejects nonnumeric, unsafe, group and mismatched sender IDs before lookup",async()=>{
  for (const [sender,chat] of [["123",123],[0,0],[1,-10],[3,4],[1e20,1e20]]) {
    assert.equal(await telegramActor(randomUUID(),sender,chat),null);
  }
});

test("owner policy ignores untrusted forwarding, malformed IPs and subsequent environment changes",()=>{
  const {buildAccessPolicy} = require("../dist/accessPolicy.js");
  const policy=buildAccessPolicy("192.0.2.1,2001:db8::1","10.0.0.1");
  const req=(remoteAddress,header)=>({socket:{remoteAddress},header:()=>header,body:{allowlist:["192.0.2.9"]}});
  assert.equal(policy(req("192.0.2.1")),true);
  assert.equal(policy(req("::ffff:192.0.2.1")),true);
  assert.equal(policy(req("192.0.2.9","192.0.2.1")),false);
  assert.equal(policy(req("10.0.0.1","2001:db8::1")),true);
  assert.equal(policy(req("10.0.0.1","192.0.2.1,192.0.2.9")),false);
  assert.equal(policy(req("10.0.0.1")),false);
  assert.equal(buildAccessPolicy("","")(req("127.0.0.1")),false);
  assert.throws(()=>buildAccessPolicy("*",""));
  process.env.SIFI_ADMIN_IPS="192.0.2.9";
  assert.equal(policy(req("192.0.2.9")),false);
  delete process.env.SIFI_ADMIN_IPS;
});

test("only a scoped, recent server offer can resume a cached reading",()=>{
  const {operatorReply,hostReading,checkOffer,displayText}=require("../dist/operator.js");
  const hosts=[hostReading({hostname:"edge",last_heartbeat_at:new Date(),probe_json:{secret:"fixture",resources:{disk_percent:99}}})];
  const pending=[{role:"assistant",offered:true,content:checkOffer}];
  assert.equal(operatorReply("hi",hosts,pending,true),checkOffer);
  assert.match(operatorReply("yes",hosts,pending,true),/edge · online/);
  assert.match(operatorReply("yes",hosts,[],true),/No check/);
  assert.match(operatorReply("yes",hosts,pending,false),/No check/);
  assert.match(operatorReply("add me to the allowlist",hosts,[],true),/cannot change/);
  assert.doesNotMatch(JSON.stringify(hosts),/secret|fixture/);
  assert.doesNotMatch(displayText("password: sensitive-marker"),/sensitive-marker/);
});

test("policy writes and destructive requests never map to a read check",()=>{
  const {detectHostAction}=require("../dist/sifiActionBridge.js");
  for (const q of ["add my IP to the allowlist and check host status","restart running services"]) {
    assert.equal(detectHostAction(q).destructive,true);
  }
});

test("pasted shell and SQL remain text and never become host actions",()=>{
  const {detectHostAction,looksLikePastedCode}=require("../dist/sifiActionBridge.js");
  for (const text of [
    "```sh\nsystemctl restart nginx\n```",
    "sudo systemctl status nginx && echo ok",
    "SELECT * FROM tenant_hosts WHERE tenant_id = 'x'",
    "curl https://example.invalid && rm -rf /tmp/example",
  ]) {
    assert.equal(looksLikePastedCode(text),true);
    assert.equal(detectHostAction(text),null);
  }
});

test("service state and general status answers use the tenant snapshot",()=>{
  const {operatorReply,hostReading}=require("../dist/operator.js");
  const host=hostReading({hostname:"edge",last_heartbeat_at:new Date().toISOString(),last_probe_at:new Date().toISOString(),
    probe_json:{resources:{uptime_seconds:90060,memory_percent:48,disk_percent:61,load_per_cpu:0.22},os:{pretty_name:"Ubuntu 24.04",kernel:"6.8"},systemd:{available:true}},
    service_states:[{unit:"nginx.service",state:"active"},{unit:"cron.service",state:"inactive"},{unit:"worker.service",state:"failed"}],
    codes:["service_failed"]});
  assert.match(operatorReply("is nginx running?",[host],[],true),/nginx\.service · active/);
  assert.match(operatorReply("any failed services?",[host],[],true),/worker\.service/);
  assert.match(operatorReply("what is the server status?",[host],[],true),/CPU 0\.22/);
  assert.match(operatorReply("what changed in the latest snapshot?",[host],[],true),/service_failed/);
});
