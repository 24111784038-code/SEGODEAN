import { getPayloadClient } from '@/lib/payload'

export async function POST(request: Request) {
  let body: unknown
  try {
    body = await request.json()
  } catch {
    return Response.json({ error: 'Format permintaan tidak valid.' }, { status: 400 })
  }

  const data = (body && typeof body === 'object' ? body : {}) as {
    name?: unknown
    username?: unknown
    email?: unknown
    password?: unknown
  }

  const name = typeof data.name === 'string' ? data.name.trim() : ''
  const username = typeof data.username === 'string' ? data.username.trim().toLowerCase() : ''
  const email = typeof data.email === 'string' ? data.email.trim().toLowerCase() : ''
  const password = typeof data.password === 'string' ? data.password : ''

  if (!name || !username || !email || password.length < 6) {
    return Response.json(
      { error: 'Nama, username, email, dan password (minimal 6 karakter) wajib diisi.' },
      { status: 400 },
    )
  }

  if (!/^[a-z0-9_.-]{3,30}$/.test(username)) {
    return Response.json(
      { error: 'Username hanya boleh berisi huruf kecil, angka, titik, atau underscore (3-30 karakter).' },
      { status: 400 },
    )
  }

  try {
    const payload = await getPayloadClient()

    const existing = await payload.find({
      collection: 'users',
      where: {
        or: [{ username: { equals: username } }, { email: { equals: email } }],
      },
      limit: 1,
      overrideAccess: true,
    })

    if (existing.docs.length > 0) {
      return Response.json(
        { error: 'Username atau email sudah terdaftar.' },
        { status: 409 },
      )
    }

    const created = await payload.create({
      collection: 'users',
      data: {
        name,
        username,
        email,
        password,
        role: 'pengelola',
      },
      overrideAccess: true,
    })

    return Response.json(
      {
        ok: true,
        user: {
          id: created.id,
          name: created.name,
          username: created.username,
          email: created.email,
        },
      },
      { status: 201 },
    )
  } catch (error) {
    console.error('[auth/register] Error:', error)
    const detail = error instanceof Error ? error.message : String(error)
    return Response.json(
      {
        error:
          process.env.NODE_ENV !== 'production'
            ? `Gagal mendaftarkan akun: ${detail}`
            : 'Gagal mendaftarkan akun. Silakan coba lagi.',
      },
      { status: 500 },
    )
  }
}
