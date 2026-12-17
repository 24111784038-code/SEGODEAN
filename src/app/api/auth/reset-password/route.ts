import { createHash } from 'node:crypto'
import { hashPasswordScrypt, validateCsrfRequest } from '@/lib/cashier-auth'
import { classifyGoogleSheetsError, getGoogleSheetsClient } from '@/lib/google-sheets'
import { resetSheetUserPassword } from '@/lib/google-sheets-users'
import { checkRateLimit, getClientIp } from '@/lib/rate-limit'

const RESET_LIMIT = 10
const RESET_WINDOW_MS = 15 * 60 * 1000

export async function POST(request: Request) {
  const csrf = validateCsrfRequest(request)
  if (!csrf.ok) {
    return Response.json({ error: csrf.error }, { status: 403 })
  }

  const ip = getClientIp(request)
  const limit = checkRateLimit(`auth-reset:${ip}`, RESET_LIMIT, RESET_WINDOW_MS)
  if (!limit.allowed) {
    return Response.json(
      { error: `Terlalu banyak percobaan reset. Coba lagi dalam ${limit.retryAfterSeconds} detik.` },
      { status: 429, headers: { 'Retry-After': String(limit.retryAfterSeconds) } },
    )
  }

  let body: unknown
  try {
    body = await request.json()
  } catch {
    return Response.json({ error: 'Format permintaan tidak valid.' }, { status: 400 })
  }

  const data = (body && typeof body === 'object' ? body : {}) as {
    token?: unknown
    password?: unknown
  }

  const token = typeof data.token === 'string' ? data.token.trim() : ''
  const password = typeof data.password === 'string' ? data.password : ''

  if (!token || password.length < 6 || password.length > 128) {
    return Response.json(
      { error: 'Token reset dan password baru (6-128 karakter) wajib diisi.' },
      { status: 400 },
    )
  }

  const client = getGoogleSheetsClient()
  if (!client.ok) {
    return Response.json({ error: client.error }, { status: client.status })
  }

  try {
    const tokenHash = createHash('sha256').update(token).digest('hex')
    const newPasswordHash = hashPasswordScrypt(password)
    const result = await resetSheetUserPassword(
      client.auth,
      client.spreadsheetId,
      tokenHash,
      newPasswordHash,
    )

    if (!result.ok) {
      return Response.json({ error: result.error }, { status: 400 })
    }

    return Response.json({
      ok: true,
      message: 'Password berhasil diperbarui. Silakan masuk dengan password baru Anda.',
    })
  } catch (error) {
    const classified = classifyGoogleSheetsError(error)
    return Response.json({ error: classified.error }, { status: classified.status })
  }
}
