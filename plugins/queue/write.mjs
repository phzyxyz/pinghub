import { randomUUID } from 'node:crypto'
import { writeFile, rename, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

export async function write(queued, oldestWaitSeconds, failedLastFiveMinutes, workersReady) {
  const values = { queued, oldestWaitSeconds, failedLastFiveMinutes, workersReady }
  if (Object.values(values).some(v => !Number.isSafeInteger(v) || v < 0))
    throw new Error('Expected non-negative integer counts and seconds')
  const dir = process.env.PINGHUB_PLUGIN_FEEDS
  const tmp = join(dir, randomUUID())
  await writeFile(tmp, JSON.stringify(values), { mode: 0o600, flag: 'wx' })
  try { await rename(tmp, join(dir, 'example.queue.json')) }
  finally { await rm(tmp, { force: true }) }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)
  await write(128, 84, 3, 4)
