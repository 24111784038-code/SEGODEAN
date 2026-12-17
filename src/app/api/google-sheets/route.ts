import {
  checkGoogleSheetsHealth,
  classifyGoogleSheetsError,
  getGoogleSheetsClient,
  isValidTransaction,
  syncTransactionsToSpreadsheet,
} from '@/lib/google-sheets'

function sameOrigin(request: Request) {
  const fetchSite = request.headers.get('sec-fetch-site')
  return fetchSite === null || fetchSite === 'same-origin'
}

function authorizeRequest(request: Request) {
  if (!sameOrigin(request) || request.headers.get('x-segodean-pin') !== '1234') {
    return {
      ok: false as const,
      response: Response.json({ error: 'Akses ditolak.' }, { status: 403 }),
    }
  }

  const client = getGoogleSheetsClient()
  if (!client.ok) {
    return {
      ok: false as const,
      response: Response.json(
        {
          connected: false,
          reason: client.reason,
          error: client.error,
          missing: client.missing,
        },
        { status: client.status },
      ),
    }
  }

  return {
    ok: true as const,
    auth: client.auth,
    spreadsheetId: client.spreadsheetId,
  }
}

export async function GET(request: Request) {
  const access = authorizeRequest(request)
  if (!access.ok) return access.response

  try {
    const health = await checkGoogleSheetsHealth(access.auth, access.spreadsheetId)
    return Response.json(health)
  } catch (error) {
    const classified = classifyGoogleSheetsError(error)
    return Response.json(
      {
        connected: false,
        reason: classified.reason,
        error: classified.error,
      },
      { status: classified.status },
    )
  }
}

export async function POST(request: Request) {
  const access = authorizeRequest(request)
  if (!access.ok) return access.response

  let body: unknown
  try {
    body = await request.json()
  } catch {
    return Response.json({ error: 'Format permintaan tidak valid.' }, { status: 400 })
  }

  const requestedTransactions =
    body && typeof body === 'object' ? (body as { transactions?: unknown }).transactions : undefined

  if (
    !Array.isArray(requestedTransactions) ||
    requestedTransactions.length < 1 ||
    requestedTransactions.length > 100 ||
    !requestedTransactions.every(isValidTransaction)
  ) {
    return Response.json(
      { error: 'Data transaksi tidak valid atau melebihi batas batch.' },
      { status: 400 },
    )
  }

  try {
    const result = await syncTransactionsToSpreadsheet(
      access.auth,
      access.spreadsheetId,
      requestedTransactions,
    )
    return Response.json(result)
  } catch (error) {
    const classified = classifyGoogleSheetsError(error)
    return Response.json(
      {
        reason: classified.reason,
        error: classified.error,
      },
      { status: classified.status },
    )
  }
}
