import { getPayloadClient } from '@/lib/payload'

export async function POST(request: Request) {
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

  try {
    const payload = await getPayloadClient()

    let loginEmail = identifier
    if (!identifier.includes('@')) {
      const found = await payload.find({
        collection: 'users',
        where: { username: { equals: identifier } },
        limit: 1,
        overrideAccess: true,
      })
      const userDoc = found.docs[0]
      if (!userDoc?.email) {
        return Response.json({ error: 'Username atau password tidak sesuai.' }, { status: 401 })
      }
      loginEmail = userDoc.email
    }

    const result = await payload.login({
      collection: 'users',
      data: {
        email: loginEmail,
        password,
      },
      overrideAccess: true,
    })

    if (!result.token || !result.user) {
      return Response.json({ error: 'Username atau password tidak sesuai.' }, { status: 401 })
    }

    const isSecure = process.env.NODE_ENV === 'production'
    const cookieParts = [
      `payload-token=${result.token}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      'Max-Age=28800',
    ]
    if (isSecure) cookieParts.push('Secure')

    return Response.json(
      {
        authenticated: true,
        user: {
          id: result.user.id,
          name: result.user.name,
          username: result.user.username,
          email: result.user.email,
          role: result.user.role,
        },
      },
      {
        status: 200,
        headers: {
          'Set-Cookie': cookieParts.join('; '),
          'Cache-Control': 'no-store',
        },
      },
    )
  } catch {
    return Response.json({ error: 'Username atau password tidak sesuai.' }, { status: 401 })
  }
}
