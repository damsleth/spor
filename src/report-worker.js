// The self-hosted server's report thread (reportWorker in src/server.js): store.rows() on a
// connection of its own, one report at a time, so a slow one never blocks ingest
import { parentPort, workerData } from "node:worker_threads"
import { requireConfig } from "./report.js"
import { openStore } from "./store.js"

const store = openStore(workerData.file)
const config = requireConfig(workerData.spor)
parentPort.on("message", ({ id, days, host, filters, close }) => {
  if (close) {
    store.close()
    parentPort.close()
    return
  }
  try {
    parentPort.postMessage({ id, rows: store.rows(days, host, config, Date.now(), filters) })
  } catch (error) {
    parentPort.postMessage({ id, error: String(error?.message || error) })
  }
})
