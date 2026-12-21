export type ChannelType = "telegram" | "slack" | "discord" | "whatsapp";
export type PlanCode = "starter" | "growth" | "scale";

export const PLAN_CHANNEL_LIMITS: Record<PlanCode, number> = {
  starter: 1,
  growth: 3,
  scale: 5,
};

const CHANNEL_PLAN_FLOOR: Record<ChannelType, PlanCode> = {
  telegram: "starter",
  slack: "growth",
  discord: "growth",
  whatsapp: "scale",
};

const PLAN_RANK: Record<PlanCode, number> = {
  starter: 1,
  growth: 2,
  scale: 3,
};

export function isPlanCode(value: unknown): value is PlanCode {
  return typeof value === "string" && value in PLAN_CHANNEL_LIMITS;
}

export function channelAllowedForPlan(planCode: string, channelType: string): boolean {
  const floor = CHANNEL_PLAN_FLOOR[channelType as ChannelType];
  const rank = PLAN_RANK[planCode as PlanCode];
  if (!floor || rank === undefined) return false;
  return rank >= PLAN_RANK[floor];
}

export function planChannelLimit(planCode: string): number {
  return PLAN_CHANNEL_LIMITS[planCode as PlanCode] ?? PLAN_CHANNEL_LIMITS.starter;
}
