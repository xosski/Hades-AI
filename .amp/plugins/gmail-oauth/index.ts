export const description =
	'Read-only Gmail access through a user-authorized Google OAuth Cloudflare Worker.'

type WorkerConfig = { url: string; token: string }

function workerConfig(): WorkerConfig {
	const url = process.env.GMAIL_WORKER_URL?.replace(/\/$/, '')
	const token = process.env.GMAIL_WORKER_API_TOKEN
	if (!url || !token) {
		throw new Error(
			'Set GMAIL_WORKER_URL and GMAIL_WORKER_API_TOKEN before starting Amp. See workers/gmail-oauth-worker/README.md.',
		)
	}
	return { url, token }
}

async function workerRequest(path: string, init: RequestInit = {}): Promise<unknown> {
	const config = workerConfig()
	const response = await fetch(`${config.url}${path}`, {
		...init,
		headers: {
			Authorization: `Bearer ${config.token}`,
			...(init.body ? { 'Content-Type': 'application/json' } : {}),
			...init.headers,
		},
	})
	const body = await response.json().catch(() => ({ error: `Worker returned HTTP ${response.status}` }))
	if (!response.ok) {
		const message =
			typeof body === 'object' && body && 'error' in body
				? String((body as { error: unknown }).error)
				: `Worker returned HTTP ${response.status}`
		throw new Error(message)
	}
	return body
}

export default async function (amp) {
	amp.registerCommand(
		'gmail-connect',
		{
			title: 'Connect Gmail',
			category: 'Gmail',
			description: 'Open Google OAuth and grant read-only Gmail access.',
		},
		async ({ system, ui }) => {
			try {
				const result = (await workerRequest('/oauth/start')) as { authorizationUrl: string }
				await system.open(result.authorizationUrl)
				await ui.notify('Complete the Google consent flow in the opened browser.')
			} catch (error) {
				await ui.notify(error instanceof Error ? error.message : String(error))
			}
		},
	)

	amp.registerTool({
		name: 'gmail_connection_status',
		title: 'Check Gmail connection',
		description: 'Check whether the Gmail OAuth worker has an authorized read-only mailbox connection.',
		inputSchema: { type: 'object', properties: {}, additionalProperties: false },
		async execute() {
			return JSON.stringify(await workerRequest('/status'), null, 2)
		},
	})

	amp.registerTool({
		name: 'gmail_search',
		title: 'Search Gmail',
		description:
			'Search the user-authorized Gmail mailbox and return message IDs, metadata, and snippets. Use Gmail search syntax; omit query for recent mail.',
		inputSchema: {
			type: 'object',
			properties: {
				query: { type: 'string', description: 'Gmail search query, such as from:example.com.' },
				maxResults: { type: 'integer', minimum: 1, maximum: 20, default: 10 },
			},
			additionalProperties: false,
		},
		async execute(input) {
			return JSON.stringify(
				await workerRequest('/gmail/search', {
					method: 'POST',
					body: JSON.stringify({
						query: typeof input.query === 'string' ? input.query : '',
						maxResults: typeof input.maxResults === 'number' ? input.maxResults : 10,
					}),
				}),
				null,
				2,
			)
		},
	})

	amp.registerTool({
		name: 'gmail_read_message',
		title: 'Read Gmail message',
		description:
			'Read one Gmail message by an ID returned by gmail_search. Returns headers and text content, capped at 50,000 characters.',
		inputSchema: {
			type: 'object',
			properties: { messageId: { type: 'string', description: 'Gmail message ID.' } },
			required: ['messageId'],
			additionalProperties: false,
		},
		async execute(input) {
			const messageId = String(input.messageId ?? '')
			if (!/^[A-Za-z0-9_-]+$/.test(messageId)) throw new Error('Invalid Gmail message ID')
			return JSON.stringify(
				await workerRequest(`/gmail/messages/${encodeURIComponent(messageId)}`),
				null,
				2,
			)
		},
	})
}
