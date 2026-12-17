import {
  buildSessionCookieHeader,
  createSessionToken,
  validateCsrfRequest,
  verifyPasswordScrypt,
} from '@/lib/cashier-auth'
import { classifyGoogleSheetsError, getGoogleSheetsClient } from '@/lib/google-sheets'
import { findSheetUserByIdentifier } from '@/lib/google-sheets-users'
import {
  getClientIp,
  peekRateLimit,
  recordRateLimitFailure,
  resetRateLimit,
} from '@/lib/rate-limit'

const LOGIN_MAX_ATTEMPTS = 5
const LOGIN_WINDOW_MS = 15 * 60 * 1000

export async function POST(request: Request) {
  const csrf = validateCsrfRequest(request)
  if (!csrf.ok) {
    return Response.json({ error: csrf.error }, { status: 403 })
  }

  const ip = getClientIp(request)
  const limitKey = `auth-login:${ip}`
  const limitStatus = peekRateLimit(limitKey, LOGIN_MAX_ATTEMPTS)
  if (!limitStatus.allowed) {
    return Response.json(
      {
        error: `Terlalu banyak percobaan login gagal. Coba lagi dalam ${limitStatus.retryAfterSeconds} detik.`,
      },
      {
        status: 429,
        headers: {
          'Retry-After': String(limitStatus.retryAfterSeconds),
          'Cache-Control': 'no-store',
        },
      },
    )
  }

  let body: unknown
  try {
    body = await request.json()
  } catch {
    return Response.json({ error: 'Format permintaan tidak valid.' }, { status: 400 })
  }

  const data = (body && typeof body === 'object' ? body : {}) as {
    identifier?: unknown
    password?: unknown
  }

  const identifier = typeof data.identifier === 'string' ? data.identifier.trim().toLowerCase() : ''
  const password = typeof data.password === 'string' ? data.password : ''

  if (!identifier || !password) {
    return Response.json({ error: 'Username/email dan password wajib diisi.' }, { status: 400 })
  }

  const client = getGoogleSheetsClient()
  if (!client.ok) {
    return Response.json({ error: client.error }, { status: client.status })
  }

  try {
    const user = await findSheetUserByIdentifier(client.auth, client.spreadsheetId, identifier)
    const passwordOk = user ? verifyPasswordScrypt(password, user.passwordHash) : false

    if (!user || !passwordOk) {
      const failed = recordRateLimitFailure(limitKey, LOGIN_MAX_ATTEMPTS, LOGIN_WINDOW_MS)
      if (!failed.allowed) {
        return Response.json(
          {
            error: `Terlalu banyak percobaan login gagal. Coba lagi dalam ${failed.retryAfterSeconds} detik.`,
          },
          {
            status: 429,
            headers: {
              'Retry-After': String(failed.retryAfterSeconds),
              'Cache-Control': 'no-store',
            },
          },
        )
      }
      return Response.json(
        { error: 'Username/email atau password tidak sesuai.' },
        { status: 401, headers: { 'Cache-Control': 'no-store' } },
      )
    }

    resetRateLimit(limitKey)

    let sessionData: ReturnType<typeof createSessionToken>
    try {
      sessionData = createSessionToken({ username: user.username, name: user.name })
    } catch {
      return Response.json(
        { error: 'CASHIER_SESSION_SECRET belum dikonfigurasi dengan benar (min. 32 karakter).' },
        { status: 503, headers: { 'Cache-Control': 'no-store' } },
      )
    }

    return Response.json(
      {
        authenticated: true,
        user: {
          id: user.id,
          name: user.name,
          username: user.username,
          email: user.email,
          role: user.role,
        },
        expiresAt: sessionData.payload.exp * 1000,
      },
      {
        status: 200,
        headers: {
          'Set-Cookie': buildSessionCookieHeader(
            request,
            sessionData.token,
            sessionData.maxAgeSeconds,
          ),
          'Cache-Control': 'no-store',
        },
      },
    )
  } catch (error) {
    const classified = classifyGoogleSheetsError(error)
    return Response.json({ error: classified.error }, { status: classified.status })
  }
}
