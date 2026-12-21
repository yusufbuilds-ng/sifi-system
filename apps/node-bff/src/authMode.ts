export function devAuthEnabled(): boolean {
  if (process.env.NODE_ENV === "production") return false;
  return String(process.env.DEV_AUTH_ENABLED || "").toLowerCase() !== "false";
}

export function bootstrapEnabled(): boolean {
  if (process.env.NODE_ENV === "production") return false;
  return String(process.env.DEV_AUTH_ENABLED || "").toLowerCase() !== "false";
}
