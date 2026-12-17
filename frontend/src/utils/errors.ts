/**
 * Extract a readable error message from thrown API, Error, or unknown values.
 *
 * Preserves non-empty `Error` / `ApiError` messages and falls back safely to
 * the caller-supplied section-specific message.
 */
export function extractErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message.trim().length > 0) {
    return err.message;
  }
  return fallback;
}
