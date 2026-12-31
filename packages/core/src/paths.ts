/** Only paths on this site: anything else would make sign-in an open redirect. */
export function safeReturnTo(value: unknown): string {
  if (typeof value !== "string" || !value.startsWith("/")) return "/";
  if (value.startsWith("//") || value.includes("\\")) return "/";
  // Browsers drop tabs and newlines inside a URL, which can turn "/\t/x" into "//x".
  if ([...value].some((c) => c.charCodeAt(0) < 32)) return "/";
  return value;
}
