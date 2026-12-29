// Run after build with redis-server and redis-cli on PATH. No network listener.
const {test}=require("node:test");
const assert=require("node:assert/strict");
const {spawn,execFileSync}=require("node:child_process");
const fs=require("node:fs");
const {reserveChat}=require("../dist/chatRateLimit.js");

test("Redis enforces concurrent, minute and day quotas independently per tenant and user",async t=>{
  const dir=fs.mkdtempSync("/tmp/sifi-rate-");
  const socket=dir+"/redis.sock";
  const server=spawn("redis-server",["--port","0","--unixsocket",socket,"--save","","--dir",dir],{stdio:"ignore"});
  t.after(async()=>{
    if(server.exitCode===null && server.pid) {
      const stopped=new Promise(resolve=>server.once("exit",resolve));
      server.kill();
      await stopped;
    }
    fs.rmSync(dir,{recursive:true,force:true});
  });
  for(let i=0;i<100&&!fs.existsSync(socket);i++) await new Promise(resolve=>setTimeout(resolve,20));
  const command=async args=>":"+execFileSync("redis-cli",["-s",socket,"--raw",...args],{encoding:"utf8"}).trim();
  const take=(tenant="a",user="one")=>reserveChat(tenant,user,true,command);
  const a=await take(), b=await take();
  assert.equal(await take(),null);
  a(); b();
  for(let i=2;i<10;i++) (await take())();
  assert.equal(await take(),null);
  (await take("b"))();
  (await take("a","two"))();
  const key="sifi:chat:{a:one}:";
  await command(["DEL",key+"minute"]);
  await command(["ZADD",key+"day",...Array.from({length:190},(_,i)=>[String(Date.now()-120000),"old"+i]).flat()]);
  assert.equal(await take(),null);
});
