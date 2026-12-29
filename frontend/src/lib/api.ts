const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL?.replace(/\/$/, '') ??
  'http://localhost:8000'

export interface HealthResponse {
  database_connected: boolean
}

export interface Finding {
  severity: string
  category: string
  title: string
  description: string
  fix_snippet: string | null
}

export interface ScanReport {
  scan_id: number
  target_url: string
  score: number
  grade: string
  created_at: string
  findings: Finding[]
}

export interface Vulnerability {
  id: string
  severity: string
  fixed_in: string[]
}

export type DependencyResults = Record<string, Vulnerability[]>

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response
  try {
    response = await fetch(`${API_BASE_URL}${path}`, init)
  } catch {
    throw new Error(
      `Could not reach the API at ${API_BASE_URL}. Start the backend or update VITE_API_BASE_URL.`,
    )
  }

  if (!response.ok) {
    let detail = `Request failed (${response.status})`
    try {
      const body: unknown = await response.json()
      if (
        typeof body === 'object' &&
        body !== null &&
        'detail' in body &&
        typeof body.detail === 'string'
      ) {
        detail = body.detail
      }
    } catch {
      // Keep the HTTP status message when the server does not return JSON.
    }
    throw new Error(detail)
  }

  try {
    return (await response.json()) as T
  } catch {
    throw new Error('The API returned an invalid JSON response.')
  }
}

export function checkHealth() {
  return request<HealthResponse>('/api/health')
}

export function createScan(targetUrl: string) {
  return request<ScanReport>('/api/scans', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target_url: targetUrl }),
  })
}

export function getScan(scanId: string) {
  return request<ScanReport>(`/api/scans/${encodeURIComponent(scanId)}`)
}

export function uploadRequirements(file: File) {
  const formData = new FormData()
  formData.append('file', file)
  return request<DependencyResults>('/api/dependencies/check', {
    method: 'POST',
    body: formData,
  })
}
