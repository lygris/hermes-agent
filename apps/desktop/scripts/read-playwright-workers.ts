export function readPlaywrightWorkers(value = process.env.PLAYWRIGHT_WORKERS) {
  if (value == null || String(value).trim() === '') {
    return undefined
  }

  const workers = Number.parseInt(String(value), 10)
  return Number.isFinite(workers) && workers > 0 ? workers : undefined
}
