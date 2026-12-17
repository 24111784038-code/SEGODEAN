import { getPayloadClient } from '@/lib/payload'

export async function POST(request: Request) {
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

  try {
    const payload = await getPayloadClient()
    const token = await payload.forgotPassword({
      collection: 'users',
      data: { email },
      disableEmail: true,
    })

    if (token) {
      console.info(`[auth/forgot-password] Reset token untuk ${email}: ${token}`)
    }

    return Response.json({
      ok: true,
      message: 'Jika email terdaftar, token reset password telah dibuat.',
      ...(process.env.NODE_ENV !== 'production' && token ? { demoResetToken: token } : {}),
    })
  } catch (error) {
    console.error('[auth/forgot-password] Error:', error)
    return Response.json({
      ok: true,
      message: 'Jika email terdaftar, token reset password telah dibuat.',
    })
  }
}
