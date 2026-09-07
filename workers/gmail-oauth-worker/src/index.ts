interface Env {
	GMAIL_TOKENS: KVNamespace
	GOOGLE_CLIENT_ID: string
	GOOGLE_CLIENT_SECRET: string
	WORKER_API_TOKEN: string
	TOKEN_ENCRYPTION_KEY: string
}

type StoredTokens = { accessToken: string; expiresAt: number; refreshToken: string }
type GoogleTokenResponse = {
	access_token?: string
	expires_in?: number
	refresh_token?: string
	error?: string
	error_description?: string
}
type GmailPart = { mimeType?: string; body?: { data?: string }; parts?: GmailPart[] }

const GOOGLE_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth'
const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token'
const GMAIL_API_URL = 'https://gmail.googleapis.com/gmail/v1/users/me'
const GMAIL_SCOPE = 'https://www.googleapis.com/auth/gmail.readonly'
const TOKEN_KEY = 'gmail:tokens'

function json(value: unknown, status = 200): Response {
	return Response.json(value, {
		status,
		headers: {
			'Cache-Control': 'no-store',
			'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
			'X-Content-Type-Options': 'nosniff',
		},
	})
}

function html(value: string, status = 200): Response {
	return new Response(value, {
		status,
		headers: {
			'Cache-Control': 'no-store',
			'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
			'Content-Type': 'text/html; charset=utf-8',
			'X-Content-Type-Options': 'nosniff',
		},
	})
}

function hasApiAuthorization(request: Request, env: Env): boolean {
	return Boolean(env.WORKER_API_TOKEN) && request.headers.get('Authorization') === `Bearer ${env.WORKER_API_TOKEN}`
}

function bytesToBase64(bytes: Uint8Array): string {
	let binary = ''
	for (const byte of bytes) binary += String.fromCharCode(byte)
	return btoa(binary)
}

function base64ToBytes(value: string): Uint8Array<ArrayBuffer> {
	const binary = atob(value)
	const bytes = new Uint8Array(new ArrayBuffer(binary.length))
	for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index)
	return bytes
}

function base64UrlToText(value: string): string {
	const normalized = value.replace(/-/g, '+').replace(/_/g, '/')
	const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=')
	return new TextDecoder().decode(base64ToBytes(padded))
}

async function encryptionKey(env: Env): Promise<CryptoKey> {
	const bytes = base64ToBytes(env.TOKEN_ENCRYPTION_KEY)
	if (bytes.byteLength !== 32) throw new Error('TOKEN_ENCRYPTION_KEY must decode to exactly 32 bytes')
	return crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt'])
}

async function saveTokens(env: Env, tokens: StoredTokens): Promise<void> {
	const iv = crypto.getRandomValues(new Uint8Array(12))
	const encrypted = await crypto.subtle.encrypt(
		{ name: 'AES-GCM', iv },
		await encryptionKey(env),
		new TextEncoder().encode(JSON.stringify(tokens)),
	)
	await env.GMAIL_TOKENS.put(
		TOKEN_KEY,
		JSON.stringify({ iv: bytesToBase64(iv), data: bytesToBase64(new Uint8Array(encrypted)) }),
	)
}

async function loadTokens(env: Env): Promise<StoredTokens | null> {
	const stored = await env.GMAIL_TOKENS.get<{ iv: string; data: string }>(TOKEN_KEY, 'json')
	if (!stored) return null
	const decrypted = await crypto.subtle.decrypt(
		{ name: 'AES-GCM', iv: base64ToBytes(stored.iv) },
		await encryptionKey(env),
		base64ToBytes(stored.data),
	)
	return JSON.parse(new TextDecoder().decode(decrypted)) as StoredTokens
}

async function exchangeToken(parameters: URLSearchParams, env: Env): Promise<GoogleTokenResponse> {
	const response = await fetch(GOOGLE_TOKEN_URL, {
		method: 'POST',
		headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
		body: parameters,
	})
	const result = (await response.json()) as GoogleTokenResponse
	if (!response.ok || !result.access_token) {
		throw new Error(result.error_description || result.error || 'Google token exchange failed')
	}
	return result
}

async function accessToken(env: Env): Promise<string> {
	const stored = await loadTokens(env)
	if (!stored) throw new Error('Gmail is not connected. Run the Gmail: Connect Gmail command in Amp.')
	if (stored.expiresAt > Date.now() + 60_000) return stored.accessToken

	const refreshed = await exchangeToken(
		new URLSearchParams({
			client_id: env.GOOGLE_CLIENT_ID,
			client_secret: env.GOOGLE_CLIENT_SECRET,
			grant_type: 'refresh_token',
			refresh_token: stored.refreshToken,
		}),
		env,
	)
	await saveTokens(env, {
		accessToken: refreshed.access_token!,
		expiresAt: Date.now() + (refreshed.expires_in ?? 3600) * 1000,
		refreshToken: refreshed.refresh_token ?? stored.refreshToken,
	})
	return refreshed.access_token!
}

async function gmailFetch(path: string, env: Env): Promise<unknown> {
	const response = await fetch(`${GMAIL_API_URL}${path}`, {
		headers: { Authorization: `Bearer ${await accessToken(env)}` },
	})
	const result = await response.json()
	if (!response.ok) {
		const reason = (result as { error?: { message?: string } }).error?.message
		throw new Error(reason || `Gmail API returned HTTP ${response.status}`)
	}
	return result
}

function headerList(payload: { headers?: Array<{ name: string; value: string }> } | undefined) {
	const wanted = new Set(['date', 'from', 'subject', 'to'])
	return Object.fromEntries(
		(payload?.headers ?? [])
			.filter((header) => wanted.has(header.name.toLowerCase()))
			.map((header) => [header.name.toLowerCase(), header.value]),
	)
}

function textParts(part: GmailPart | undefined): string[] {
	if (!part) return []
	const nested = (part.parts ?? []).flatMap(textParts)
	if (part.mimeType === 'text/plain' && part.body?.data) {
		try {
			return [base64UrlToText(part.body.data), ...nested]
		} catch {
			return nested
		}
	}
	return nested
}

async function startOAuth(request: Request, env: Env): Promise<Response> {
	const redirectUri = `${new URL(request.url).origin}/oauth/callback`
	const state = bytesToBase64(crypto.getRandomValues(new Uint8Array(32)))
	await env.GMAIL_TOKENS.put(`oauth-state:${state}`, redirectUri, { expirationTtl: 600 })
	const authorizationUrl = new URL(GOOGLE_AUTH_URL)
	authorizationUrl.search = new URLSearchParams({
		access_type: 'offline',
		client_id: env.GOOGLE_CLIENT_ID,
		include_granted_scopes: 'true',
		prompt: 'consent',
		redirect_uri: redirectUri,
		response_type: 'code',
		scope: `openid email ${GMAIL_SCOPE}`,
		state,
	}).toString()
	return json({ authorizationUrl: authorizationUrl.toString() })
}

async function finishOAuth(request: Request, env: Env): Promise<Response> {
	const url = new URL(request.url)
	const state = url.searchParams.get('state')
	const code = url.searchParams.get('code')
	if (!state || !code) return html('<h1>Gmail connection failed</h1><p>Missing OAuth code or state.</p>', 400)

	const stateKey = `oauth-state:${state}`
	const redirectUri = await env.GMAIL_TOKENS.get(stateKey)
	await env.GMAIL_TOKENS.delete(stateKey)
	if (!redirectUri) return html('<h1>Gmail connection failed</h1><p>OAuth state expired or invalid.</p>', 400)

	const token = await exchangeToken(
		new URLSearchParams({
			client_id: env.GOOGLE_CLIENT_ID,
			client_secret: env.GOOGLE_CLIENT_SECRET,
			code,
			grant_type: 'authorization_code',
			redirect_uri: redirectUri,
		}),
		env,
	)
	if (!token.refresh_token) {
		return html('<h1>Gmail connection failed</h1><p>Google did not return a refresh token.</p>', 400)
	}
	await saveTokens(env, {
		accessToken: token.access_token!,
		expiresAt: Date.now() + (token.expires_in ?? 3600) * 1000,
		refreshToken: token.refresh_token,
	})
	return html('<h1>Gmail connected</h1><p>You can close this window and return to Amp.</p>')
}

async function status(env: Env): Promise<Response> {
	const stored = await loadTokens(env)
	if (!stored) return json({ connected: false })
	const profile = (await gmailFetch('/profile', env)) as {
		emailAddress?: string
		messagesTotal?: number
		threadsTotal?: number
	}
	return json({
		connected: true,
		emailAddress: profile.emailAddress,
		messagesTotal: profile.messagesTotal,
		threadsTotal: profile.threadsTotal,
	})
}

async function searchMessages(request: Request, env: Env): Promise<Response> {
	const input = (await request.json().catch(() => ({}))) as { query?: unknown; maxResults?: unknown }
	const query = typeof input.query === 'string' ? input.query.slice(0, 500) : ''
	const requestedMax = typeof input.maxResults === 'number' ? Math.trunc(input.maxResults) : 10
	const maxResults = Math.max(1, Math.min(20, requestedMax))
	const parameters = new URLSearchParams({ maxResults: String(maxResults) })
	if (query) parameters.set('q', query)
	const listing = (await gmailFetch(`/messages?${parameters}`, env)) as {
		messages?: Array<{ id: string; threadId: string }>
		resultSizeEstimate?: number
	}
	const messages = await Promise.all(
		(listing.messages ?? []).map(async ({ id, threadId }) => {
			const message = (await gmailFetch(
				`/messages/${encodeURIComponent(id)}?format=metadata&metadataHeaders=Date&metadataHeaders=From&metadataHeaders=To&metadataHeaders=Subject`,
				env,
			)) as { snippet?: string; payload?: { headers?: Array<{ name: string; value: string }> } }
			return { id, threadId, ...headerList(message.payload), snippet: message.snippet }
		}),
	)
	return json({ query, resultSizeEstimate: listing.resultSizeEstimate ?? 0, messages })
}

async function readMessage(messageId: string, env: Env): Promise<Response> {
	const message = (await gmailFetch(`/messages/${encodeURIComponent(messageId)}?format=full`, env)) as {
		id?: string
		threadId?: string
		snippet?: string
		payload?: GmailPart & { headers?: Array<{ name: string; value: string }> }
	}
	const completeBody = textParts(message.payload).join('\n\n')
	const body = completeBody.slice(0, 50_000)
	return json({
		id: message.id,
		threadId: message.threadId,
		...headerList(message.payload),
		snippet: message.snippet,
		body,
		truncated: completeBody.length > body.length,
	})
}

export default {
	async fetch(request: Request, env: Env): Promise<Response> {
		try {
			const url = new URL(request.url)
			if (request.method === 'GET' && url.pathname === '/oauth/callback') return finishOAuth(request, env)
			if (!hasApiAuthorization(request, env)) return json({ error: 'Unauthorized' }, 401)
			if (request.method === 'GET' && url.pathname === '/oauth/start') return startOAuth(request, env)
			if (request.method === 'GET' && url.pathname === '/status') return status(env)
			if (request.method === 'POST' && url.pathname === '/gmail/search') return searchMessages(request, env)
			const messageMatch = request.method === 'GET' && url.pathname.match(/^\/gmail\/messages\/([A-Za-z0-9_-]+)$/)
			if (messageMatch) return readMessage(messageMatch[1], env)
			return json({ error: 'Not found' }, 404)
		} catch (error) {
			return json({ error: error instanceof Error ? error.message : 'Unexpected worker error' }, 500)
		}
	},
}


