import { apiPost } from '../../lib/api.js'

export const resetNodeTraffic = (id) => apiPost('traffic-reset', { node: id })
export const changeKernelTune = (id, action) => apiPost('node-kernel-tune', { id, action })
export const deleteNode = (id, force = false, skip = false) =>
  apiPost('node-del', { id, force, ...(skip ? { cdn_skip: true } : {}) })
