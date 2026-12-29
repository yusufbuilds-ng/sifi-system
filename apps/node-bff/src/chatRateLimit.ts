import {randomUUID} from "node:crypto";
import type {RequestHandler} from "express";
import type {IdentityRequest} from "./identityAuth.js";
import {redisCommand} from "./redisConfig.js";

// Rolling windows. Unique leases release on response close or expire after a crash.
const acquire = `
local t=redis.call('TIME')
local now=t[1]*1000+math.floor(t[2]/1000)
local windows={60000,86400000,180000}
local limits={10,200,2}
for i,key in ipairs(KEYS) do
  redis.call('ZREMRANGEBYSCORE',key,'-inf',now-windows[i])
  if redis.call('ZCARD',key)>=limits[i] then return 0 end
end
for i,key in ipairs(KEYS) do
  redis.call('ZADD',key,now,ARGV[1])
  redis.call('PEXPIRE',key,windows[i])
end
return 1`;

export async function reserveChat(tenant:string,user:string,stream=true,command=redisCommand) {
  const prefix = "sifi:chat:{"+tenant+":"+user+"}:";
  const keys = [prefix+"minute",prefix+"day"];
  if (stream) keys.push(prefix+"streams");
  const id = randomUUID();
  const result = await command(["EVAL",acquire,String(keys.length),...keys,id]);
  if (result === ":0") return null;
  if (result !== ":1") throw new Error("quota_unavailable");
  return () => {
    if (stream) void command(["ZREM",keys[2],id]).catch(()=>console.warn("lease_release_failed"));
  };
}

export const chatRateLimit: RequestHandler = async (req:IdentityRequest,res,next) => {
  try {
    const release = await reserveChat(req.tenantId!,req.identity!.user_id!);
    if (!release) return res.status(429).json({error:"chat_limit"});
    if (res.destroyed) return release();
    res.once("close",release);
    next();
  } catch { res.status(503).json({error:"quota_unavailable"}); }
};
