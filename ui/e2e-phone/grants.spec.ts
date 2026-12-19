// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { expect, test } from '@playwright/test'
import { AGENT, installMocks, TID, UID } from './fixtures'

test('selected destination stays in place as the owner checks an action, tests and saves', async ({ page, context }) => {
  await installMocks(context, new Set())
  const path = `/api/tenant/${TID}/grants`
  const rule = { src: [`device:${AGENT}`], dst: [`device:${AGENT}`], app: ['manage'] }
  const request = { user_id: UID, device_id: AGENT, target_id: AGENT }
  const policy = {
    groups: {}, tags: {}, postures: {}, grants: [rule],
    tests: [{ ...request, app: 'manage', allow: true }, { ...request, app: 'files', allow: false }],
  }
  const snapshot = {
    revision: 2, policy, owner_id: UID, can_write: true,
    paired: true, paired_device_id: AGENT, paired_until: Math.floor(Date.now() / 1000) + 3600,
    users: [{ id: UID, name: 'Alex' }],
    devices: [{ id: AGENT, name: 'Studio laptop', os: 'macOS', contained: false }],
  }
  const writes: unknown[] = []
  await page.route(`**${path}`, route => {
    if (route.request().method() === 'GET') return route.fulfill({ json: snapshot })
    const body = route.request().postDataJSON()
    writes.push(body)
    return route.fulfill({ json: { ...snapshot, revision: 3, policy: body.policy } })
  })
  await page.route(`**${path}/check`, route => route.fulfill({
    json: { passed: true, results: [{ allow: true, matched: [1] }, { allow: false, matched: [] }] },
  }))

  await page.goto(`/tenant/${TID}/admin/grants`)
  const editor = page.getByTestId('grants')
  await expect(editor.getByTestId('rule-dst')).toContainText('Studio laptop')
  expect(await editor.evaluate(el => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(1)
  const checkbox = editor.getByTestId('grant-exec').locator('input')
  await checkbox.scrollIntoViewIfNeeded()
  await editor.getByTestId('rule-dst').locator('input').focus()
  // Blurring the multi-select must not shift the checkbox between pointer down and up.
  await checkbox.check()
  await expect(editor.getByTestId('save-grants')).toBeDisabled()
  await editor.getByTestId('check-grants').click()
  await editor.getByTestId('save-grants').click()
  expect(writes).toEqual([])
  await page.getByTestId('confirm-grants').click()
  await expect(editor).toContainText('Revision 3')
  expect(writes).toEqual([{ revision: 2, policy: { ...policy, grants: [{ ...rule, app: ['manage', 'exec'] }] } }])
})
