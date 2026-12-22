const CONNECTION_ERROR =
  'No se pudo conectar con el backend. Revisá que esté corriendo.'

class ApiError extends Error {
  constructor(message, status) {
    super(message)
    this.status = status
  }
}

async function request(path, options) {
  let response
  try {
    response = await fetch(path, options)
  } catch {
    throw new ApiError(CONNECTION_ERROR)
  }
  if (response.status === 204) return null
  const body = await response.json().catch(() => null)
  if (response.ok && body) return body
  // Sin JSON no respondió FastAPI, sino el proxy de Vite.
  const detail = typeof body?.detail === 'string' ? body.detail : null
  throw new ApiError(detail ?? CONNECTION_ERROR, response.status)
}

/** Agrega un archivo a la fila del backend y devuelve su id. */
export async function createScan(file) {
  const body = new FormData()
  body.append('file', file)
  return (await request('/api/scan', { method: 'POST', body })).id
}

export function listScans() {
  return request('/api/scans')
}

/** Información de VirusTotal sobre un archivo terminado. */
export async function getDetail(scanId) {
  const { detalle } = await request(`/api/scan/${scanId}`)
  if (!detalle) throw new ApiError('No hay detalle para este archivo')
  return detalle
}

/** Quita un archivo de la fila. Devuelve false si justo se está escaneando. */
export async function deleteScan(scanId) {
  try {
    await request(`/api/scan/${scanId}`, { method: 'DELETE' })
  } catch (error) {
    if (error.status === 409) return false
    if (error.status !== 404) throw error // 404: ya no estaba
  }
  return true
}
