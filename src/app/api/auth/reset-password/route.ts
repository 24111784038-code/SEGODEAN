import { getPayloadClient } from '@/lib/payload'

export async function POST(request: Request) {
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

  if (!token || password.length < 6) {
    return Response.json(
      { error: 'Token reset dan password baru (minimal 6 karakter) wajib diisi.' },
      { status: 400 },
    )
  }

  try {
    const payload = await getPayloadClient()
    await payload.resetPassword({
      collection: 'users',
      data: { token, password },
      overrideAccess: true,
    })

    return Response.json({
      ok: true,
      message: 'Password berhasil diperbarui. Silakan masuk dengan password baru Anda.',
    })
  } catch {
    return Response.json(
      { error: 'Token reset tidak valid atau sudah kedaluwarsa.' },
      { status: 400 },
    )
  }
}
