import { createHash, randomBytes } from 'node:crypto'
import { validateCsrfRequest } from '@/lib/cashier-auth'
import { classifyGoogleSheetsError, getGoogleSheetsClient } from '@/lib/google-sheets'
import { setSheetUserResetToken } from '@/lib/google-sheets-users'
import { checkRateLimit, getClientIp } from '@/lib/rate-limit'

const FORGOT_LIMIT = 5
const FORGOT_WINDOW_MS = 15 * 60 * 1000
const RESET_TTL_MS = 15 * 60 * 1000

export async function POST(request: Request) {
  const csrf = validateCsrfRequest(request)
  if (!csrf.ok) {
    return Response.json({ error: csrf.error }, { status: 403 })
  }

  const ip = getClientIp(request)
  const limit = checkRateLimit(`auth-forgot:${ip}`, FORGOT_LIMIT, FORGOT_WINDOW_MS)
  if (!limit.allowed) {
    return Response.json(
      { error: `Terlalu banyak permintaan reset. Coba lagi dalam ${limit.retryAfterSeconds} detik.` },
      { status: 429, headers: { 'Retry-After': String(limit.retryAfterSeconds) } },
    )
  }

  let body: unknown
  try {
    body = await request.json()
  } catch {
    return Response.json({ error: 'Format permintaan tidak valid.' }, { status: 400 })
  }

  const email =
    body && typeof body === 'object' && typeof (body as { email?: unknown }).email === 'string'
      ? (body as { email: string }).email.trim().toLowerCase()
      : ''

  if (!email) {
    return Response.json({ error: 'Email wajib diisi.' }, { status: 400 })
  }

  const client = getGoogleSheetsClient()
  if (!client.ok) {
    return Response.json({ error: client.error }, { status: client.status })
  }

  try {
    const rawToken = randomBytes(16).toString('hex')
    const tokenHash = createHash('sha256').update(rawToken).digest('hex')
    const expiresAtIso = new Date(Date.now() + RESET_TTL_MS).toISOString()

    const updated = await setSheetUserResetToken(
      client.auth,
      client.spreadsheetId,
      email,
      tokenHash,
      expiresAtIso,
    )

    if (updated) {
      console.info(`[auth/forgot-password] Reset token untuk ${email}: ${rawToken}`)
    }

    return Response.json({
      ok: true,
      message: 'Jika email terdaftar, token reset password telah dibuat.',
      ...(process.env.NODE_ENV !== 'production' && updated ? { demoResetToken: rawToken } : {}),
    })
  } catch (error) {
    const classified = classifyGoogleSheetsError(error)
    return Response.json({ error: classified.error }, { status: classified.status })
  }
}
