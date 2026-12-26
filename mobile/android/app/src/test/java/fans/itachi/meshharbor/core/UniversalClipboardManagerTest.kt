package fans.itachi.meshharbor.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UniversalClipboardManagerTest {

    @Test
    fun singleToggleControlsBothDirections() {
        val mgr = UniversalClipboardManager()
        val disabled = ClipboardSyncConfig(enabled = false, skipConcealed = true)

        val remote = mgr.evaluateRemoteIncoming(disabled, "from pc", null, concealed = false)
        assertFalse(remote.shouldApply)
        assertEquals("disabled", remote.skipReason)

        val local = mgr.evaluateLocalPush(disabled, "from phone", isSensitive = false)
        assertFalse(local.shouldPush)
        assertEquals("disabled", local.skipReason)
    }

    @Test
    fun sensitiveAndConcealedItemsAreSkippedWhenSkipConcealedIsEnabled() {
        val mgr = UniversalClipboardManager()
        val enabled = ClipboardSyncConfig(enabled = true, skipConcealed = true)

        // Android password manager item (`ClipDescription.EXTRA_IS_SENSITIVE == true`)
        val localSecret = mgr.evaluateLocalPush(enabled, "S3cr3t-P@ssw0rd!", isSensitive = true)
        assertFalse(localSecret.shouldPush)
        assertEquals("sensitive_skipped", localSecret.skipReason)

        // Remote concealed item from macOS/Windows password manager
        val remoteSecret = mgr.evaluateRemoteIncoming(enabled, "OTP-918273", null, concealed = true)
        assertFalse(remoteSecret.shouldApply)
        assertEquals("concealed", remoteSecret.skipReason)
    }

    @Test
    fun sha256LoopGuardBlocksPcToAndroidToPcAndAndroidToPcToAndroidEchoes() {
        val mgr = UniversalClipboardManager()
        val enabled = ClipboardSyncConfig(enabled = true, skipConcealed = true)

        // 1. PC -> Android: accepted & applied
        val pcText = "kubectl get pods -n meshharbor"
        val pcSha = UniversalClipboardManager.sha256Hex(pcText)
        val apply1 = mgr.evaluateRemoteIncoming(enabled, pcText, pcSha, concealed = false)
        assertTrue(apply1.shouldApply)
        assertEquals(pcSha, apply1.sha256)
        mgr.recordRemoteApplied(apply1.sha256!!)

        // 2. App resumes on Android and reads ClipboardManager -> same SHA-256 MUST NOT loop back to PC!
        val echoPush = mgr.evaluateLocalPush(enabled, pcText, isSensitive = false)
        assertFalse(echoPush.shouldPush)
        assertEquals("loop_guard_remote_origin", echoPush.skipReason)

        // 3. User copies NEW text on Android -> pushes cleanly!
        val phoneText = "OnePlus 8T build verified"
        val push1 = mgr.evaluateLocalPush(enabled, phoneText, isSensitive = false)
        assertTrue(push1.shouldPush)
        val phoneSha = push1.sha256!!
        mgr.recordLocalPushed(phoneSha)

        // 4. Unchanged local clipboard on next resume -> skipped as unchanged
        val pushDup = mgr.evaluateLocalPush(enabled, phoneText, isSensitive = false)
        assertFalse(pushDup.shouldPush)
        assertEquals("unchanged", pushDup.skipReason)

        // 5. Server echoes `clipboard_synced` back to Android -> SHA-256 loop-guard blocks re-apply!
        val echoRemote = mgr.evaluateRemoteIncoming(enabled, phoneText, phoneSha, concealed = false)
        assertFalse(echoRemote.shouldApply)
        assertEquals("loop_guard_self_echo", echoRemote.skipReason)
    }

    @Test
    fun p111AccountEpochStartsAtOneRejectsZeroAndStalePushAndParsesNestedItemPayload() {
        val mgr = UniversalClipboardManager()
        val enabled = ClipboardSyncConfig(enabled = true, skipConcealed = true)
        val epochBefore = mgr.currentEpoch()

        // Epoch MUST start at 1L (NEVER 0L), and epoch 0L MUST NEVER bypass stale-event fencing (P1-11)!
        assertEquals(1L, epochBefore)
        assertFalse("Epoch 0L MUST NEVER be considered current", mgr.isEpochCurrent(0L))
        val epochZeroRemote = mgr.evaluateRemoteIncoming(enabled, "buffered-epoch-0", null, concealed = false, eventEpoch = 0L)
        assertFalse(epochZeroRemote.shouldApply)
        assertEquals("stale_account_epoch", epochZeroRemote.skipReason)
        val epochZeroLocal = mgr.evaluateLocalPush(enabled, "stale-push-0", isSensitive = false, expectedEpoch = 0L)
        assertFalse(epochZeroLocal.shouldPush)
        assertEquals("stale_account_epoch", epochZeroLocal.skipReason)

        val textA = "account-A secret note"
        val shaA = UniversalClipboardManager.sha256Hex(textA)
        mgr.recordLocalPushed(shaA, expectedEpoch = epochBefore)
        assertFalse(mgr.evaluateLocalPush(enabled, textA, isSensitive = false, expectedEpoch = epochBefore).shouldPush)

        // Account switch / logout advances monotonic epoch (>= 2L)
        val epochAfter = mgr.advanceAccountEpoch()
        assertTrue(epochAfter > epochBefore)
        assertFalse(mgr.isEpochCurrent(epochBefore))
        assertTrue(mgr.isEpochCurrent(epochAfter))

        // Stale incoming event AND stale outgoing push from previous account epoch are BOTH rejected
        val staleEvent = mgr.evaluateRemoteIncoming(enabled, "old-account text", null, concealed = false, eventEpoch = epochBefore)
        assertFalse(staleEvent.shouldApply)
        assertEquals("stale_account_epoch", staleEvent.skipReason)
        assertFalse(mgr.recordRemoteApplied(shaA, expectedEpoch = epochBefore))

        val stalePush = mgr.evaluateLocalPush(enabled, "fresh text", isSensitive = false, expectedEpoch = epochBefore)
        assertFalse(stalePush.shouldPush)
        assertEquals("stale_account_epoch", stalePush.skipReason)
        assertFalse(mgr.recordLocalPushed(shaA, expectedEpoch = epochBefore))

        // Future-proof parsing: nested-only `item` payload without duplicated top-level fields (P1-11)
        val nestedOnly = ClipboardSyncEvent.fromJson(
            org.json.JSONObject(
                """
                {
                  "type": "clipboard_synced",
                  "item": {
                    "id": "item-nested-1",
                    "content_type": "text/plain",
                    "text": "from nested item only",
                    "sha256": "deadbeef01",
                    "source_device_id": "mac-1",
                    "source_device_name": "MacBook",
                    "concealed": false
                  }
                }
                """.trimIndent(),
            ),
        )
        assertEquals("item-nested-1", nestedOnly.itemId)
        assertEquals("text/plain", nestedOnly.contentType)
        assertEquals("from nested item only", nestedOnly.text)
        assertEquals("deadbeef01", nestedOnly.sha256)
        assertEquals("mac-1", nestedOnly.sourceDeviceId)
        assertEquals("MacBook", nestedOnly.sourceDeviceName)
        assertFalse(nestedOnly.concealed)
    }

    @Test
    fun p112AccountSwitchPreservesClipboardBaselineSoPriorAccountTextNeverUploadsToNewAccount() {
        val mgr = UniversalClipboardManager()
        val enabled = ClipboardSyncConfig(enabled = true, skipConcealed = true)

        // 1. Account A had sensitive/private text pushed or sitting in Android's OS clipboard
        val accountAText = "Account-A confidential token"
        val accountASha = UniversalClipboardManager.sha256Hex(accountAText)
        val epoch1 = mgr.currentEpoch()
        assertTrue(mgr.recordLocalPushed(accountASha, expectedEpoch = epoch1))

        // Switch to Account B with current OS clipboard captured explicitly
        val epoch2 = mgr.advanceAccountEpoch(currentSystemClipboardSha256 = accountASha)
        assertEquals(2L, epoch2)

        // When Account B regains focus, unchanged Account A clipboard MUST NOT silently upload to Account B!
        val blockedA = mgr.evaluateLocalPush(enabled, accountAText, isSensitive = false, expectedEpoch = epoch2)
        assertFalse("Pre-existing Account A clipboard MUST NOT upload to Account B", blockedA.shouldPush)
        assertEquals("account_switch_baseline", blockedA.skipReason)

        // Account B CAN receive incoming remote items cleanly (Account A echo digests do not block Account B!)
        val remoteForB = mgr.evaluateRemoteIncoming(enabled, accountAText, accountASha, concealed = false, eventEpoch = epoch2)
        assertTrue(remoteForB.shouldApply)

        // Brand-new text copied under Account B uploads cleanly
        val accountBText = "Fresh copy made in Account B"
        val allowedB = mgr.evaluateLocalPush(enabled, accountBText, isSensitive = false, expectedEpoch = epoch2)
        assertTrue(allowedB.shouldPush)
        mgr.recordLocalPushed(allowedB.sha256!!, expectedEpoch = epoch2)

        // 2. Background switch where OS clipboard could NOT be read at switch time (currentSystemClipboardSha256 == null)
        val epoch3 = mgr.advanceAccountEpoch(currentSystemClipboardSha256 = null)
        val unpushedPriorText = "Copied while sync was off on Account B"
        val firstFocus = mgr.evaluateLocalPush(enabled, unpushedPriorText, isSensitive = false, expectedEpoch = epoch3)
        assertFalse("First focus regain after background switch MUST capture baseline without uploading", firstFocus.shouldPush)
        assertEquals("account_switch_baseline", firstFocus.skipReason)
        // Subsequent copy of truly new text under Account C pushes normally
        val freshC = mgr.evaluateLocalPush(enabled, "Brand new on Account C", isSensitive = false, expectedEpoch = epoch3)
        assertTrue(freshC.shouldPush)
    }

    @Test
    fun p112ExtraIsSensitiveSharePathAndConcealedIncomingEventAreRespected() {
        val mgr = UniversalClipboardManager()
        val skipCfg = ClipboardSyncConfig(enabled = true, skipConcealed = true)
        val allowCfg = ClipboardSyncConfig(enabled = true, skipConcealed = false)

        // Intent / ClipDescription extras carrying EXTRA_IS_SENSITIVE (API 33+ & legacy key)
        val sensitiveExtras = mapOf(UniversalClipboardManager.LEGACY_EXTRA_IS_SENSITIVE to true)
        val normalExtras = mapOf(UniversalClipboardManager.LEGACY_EXTRA_IS_SENSITIVE to false)
        assertTrue(UniversalClipboardManager.hasSensitiveFlag { sensitiveExtras[it] == true })
        assertFalse(UniversalClipboardManager.hasSensitiveFlag { normalExtras[it] == true })

        // Direct share path uses forcePush=true, yet MUST STILL skip when sensitive + skipConcealed=true
        val shareSensitiveSkip = mgr.evaluateLocalPush(skipCfg, "OTP 482910", isSensitive = true, forcePush = true)
        assertFalse(shareSensitiveSkip.shouldPush)
        assertEquals("sensitive_skipped", shareSensitiveSkip.skipReason)

        // When user explicitly disables skipConcealed, push proceeds (preserving concealed=true on wire)
        val shareSensitiveAllowed = mgr.evaluateLocalPush(allowCfg, "OTP 482910", isSensitive = true, forcePush = true)
        assertTrue(shareSensitiveAllowed.shouldPush)

        // Incoming clipboard_synced carrying concealed flag (top-level or nested item) is parsed & blocked
        val nestedConcealed = ClipboardSyncEvent.fromJson(
            org.json.JSONObject("""{"type":"clipboard_synced","item":{"id":"i1","text":"pw123","concealed":true}}"""),
        )
        assertTrue(nestedConcealed.concealed)
        val incomingDecision = mgr.evaluateRemoteIncoming(skipCfg, nestedConcealed.text, nestedConcealed.sha256, concealed = nestedConcealed.concealed)
        assertFalse(incomingDecision.shouldApply)
        assertEquals("concealed", incomingDecision.skipReason)
    }

    @Test
    fun p112ForcePushSharedTextPreservesPriorAccountOsClipboardBaselineAcrossFocusRegain() {
        val enabled = ClipboardSyncConfig(enabled = true, skipConcealed = true)

        // Scenario 1: Explicit OS clipboard baseline captured on switch (Account A -> Account B)
        val mgr1 = UniversalClipboardManager()
        val accountAClip = "Account-A private API key"
        val accountASha = UniversalClipboardManager.sha256Hex(accountAClip)
        mgr1.recordLocalPushed(accountASha, expectedEpoch = mgr1.currentEpoch())

        val epochB = mgr1.advanceAccountEpoch(currentSystemClipboardSha256 = accountASha)
        // User force-pushes shared text from Share Sheet (does NOT replace Android OS clipboard!)
        val sharedText = "Article link shared from Chrome"
        val shareDecision = mgr1.evaluateLocalPush(
            config = enabled,
            text = sharedText,
            isSensitive = false,
            forcePush = true,
            expectedEpoch = epochB,
            fromSystemClipboard = false,
        )
        assertTrue("Share Sheet force-push must be allowed", shareDecision.shouldPush)
        assertTrue(
            mgr1.recordLocalPushed(
                sha256 = shareDecision.sha256!!,
                expectedEpoch = epochB,
                replacesSystemClipboard = false,
            ),
        )
        // Self-echo of sharedText from server is still blocked by loop guard
        val echoShared = mgr1.evaluateRemoteIncoming(enabled, sharedText, shareDecision.sha256, concealed = false, eventEpoch = epochB)
        assertFalse(echoShared.shouldApply)
        assertEquals("loop_guard_self_echo", echoShared.skipReason)

        // Account B regains window focus -> Android OS clipboard STILL holds Account A's unchanged text!
        // Prior-account baseline MUST still block uploading Account A's text under Account B (P1-12)!
        val focusRegainA = mgr1.evaluateLocalPush(
            config = enabled,
            text = accountAClip,
            isSensitive = false,
            forcePush = false,
            expectedEpoch = epochB,
            fromSystemClipboard = true,
        )
        assertFalse("Unchanged Account A OS clipboard MUST NOT upload to Account B after Share Sheet force-push", focusRegainA.shouldPush)
        assertEquals("account_switch_baseline", focusRegainA.skipReason)

        // Scenario 2: Background switch where OS clipboard was unreadable (pendingSystemBaselineCapture = true)
        val mgr2 = UniversalClipboardManager()
        val epochB2 = mgr2.advanceAccountEpoch(currentSystemClipboardSha256 = null)
        // User shares text from Share Sheet BEFORE MainActivity ever regains focus
        val shareDecision2 = mgr2.evaluateLocalPush(
            config = enabled,
            text = sharedText,
            isSensitive = false,
            forcePush = true,
            expectedEpoch = epochB2,
            fromSystemClipboard = false,
        )
        assertTrue(shareDecision2.shouldPush)
        assertTrue(
            mgr2.recordLocalPushed(
                sha256 = shareDecision2.sha256!!,
                expectedEpoch = epochB2,
                replacesSystemClipboard = false,
            ),
        )
        // First focus regain under Account B reads Account A's pre-existing OS clipboard -> MUST capture baseline & skip!
        val firstFocus2 = mgr2.evaluateLocalPush(
            config = enabled,
            text = "Pre-existing Account A clipboard",
            isSensitive = false,
            forcePush = false,
            expectedEpoch = epochB2,
            fromSystemClipboard = true,
        )
        assertFalse("Pending OS clipboard baseline MUST survive Share Sheet force-push (P1-12)", firstFocus2.shouldPush)
        assertEquals("account_switch_baseline", firstFocus2.skipReason)

        // Copying genuinely fresh text into OS clipboard under Account B still uploads cleanly
        val freshB = mgr2.evaluateLocalPush(
            config = enabled,
            text = "Fresh copy on Account B",
            isSensitive = false,
            forcePush = false,
            expectedEpoch = epochB2,
            fromSystemClipboard = true,
        )
        assertTrue("Fresh OS clipboard copy under Account B must upload cleanly", freshB.shouldPush)
    }
}
