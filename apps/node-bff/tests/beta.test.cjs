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
