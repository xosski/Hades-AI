import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'

const source = await readFile(new URL('../src/index.ts', import.meta.url), 'utf8')

test('uses read-only Gmail scope', () => {
	assert.match(source, /https:\/\/www\.googleapis\.com\/auth\/gmail\.readonly/)
	assert.doesNotMatch(source, /gmail\.modify|mail\.google\.com/)
})

test('requires API authorization before Gmail routes', () => {
	const authorizationCheck = source.indexOf('if (!hasApiAuthorization(request, env))')
	const searchRoute = source.indexOf("url.pathname === '/gmail/search'")
	assert.ok(authorizationCheck > 0)
	assert.ok(searchRoute > authorizationCheck)
})

test('encrypts token data before KV storage', () => {
	assert.match(source, /crypto\.subtle\.encrypt/)
	assert.match(source, /AES-GCM/)
	assert.doesNotMatch(source, /GMAIL_TOKENS\.put\(TOKEN_KEY, JSON\.stringify\(tokens\)/)
})
