package fans.itachi.meshharbor.core

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class AccountDispatchGateTest {

    @Test
    fun p104AndP111ReadWriteLockExcludesStaleDispatchDuringAndAfterAccountMutation() {
        val gate = AccountDispatchGate(initialEpoch = 1L)
        val activeAccount = AtomicReference<String?>("acc-A")
        val initialEpoch = gate.currentEpoch()

        val readerEnteredNative = CountDownLatch(1)
        val allowReaderExit = CountDownLatch(1)
        val writerEnteredNative = CountDownLatch(1)
        val allowWriterExit = CountDownLatch(1)
        val overlapDetected = AtomicBoolean(false)
        val activeReadersInNative = AtomicInteger(0)
        val writerInNative = AtomicBoolean(false)

        // 1. In-flight Account A dispatch enters readLock -> native call
        val inFlightReader = Thread {
            val res = gate.executeAccountScopedLocked(
                expectedAccountId = "acc-A",
                expectedEpoch = initialEpoch,
                currentActiveAccountIdProvider = { activeAccount.get() },
                onRejected = { "rejected:$it" },
                block = {
                    activeReadersInNative.incrementAndGet()
                    if (writerInNative.get()) overlapDetected.set(true)
                    readerEnteredNative.countDown()
                    assertTrue(allowReaderExit.await(5, TimeUnit.SECONDS))
                    if (writerInNative.get()) overlapDetected.set(true)
                    activeReadersInNative.decrementAndGet()
                    "ok:acc-A"
                },
            )
            assertEquals("ok:acc-A", res)
        }
        inFlightReader.start()
        assertTrue("In-flight reader should enter native section", readerEnteredNative.await(5, TimeUnit.SECONDS))

        // 2. Account-changing RPC (e.g. auth.poll_device_login / auth.switch_account) calls
        //    beginTransition() then acquires writeLock -> MUST wait until in-flight reader exits!
        val writerThread = Thread {
            gate.beginTransition()
            try {
                gate.executeAccountMutationLocked {
                    writerInNative.set(true)
                    if (activeReadersInNative.get() > 0) overlapDetected.set(true)
                    writerEnteredNative.countDown()
                    assertTrue(allowWriterExit.await(5, TimeUnit.SECONDS))
                    activeAccount.set("acc-B")
                    gate.markIdentityAuthoritative()
                    if (activeReadersInNative.get() > 0) overlapDetected.set(true)
                    writerInNative.set(false)
                }
            } finally {
                gate.endTransition()
            }
        }
        writerThread.start()

        // Writer MUST NOT enter native section while in-flight reader holds readLock!
        assertFalse(
            "Account mutation writeLock MUST block while account-scoped readLock is active",
            writerEnteredNative.await(80, TimeUnit.MILLISECONDS),
        )

        // Release in-flight reader -> writer immediately enters writeLock
        allowReaderExit.countDown()
        assertTrue("Writer should enter writeLock once reader exits", writerEnteredNative.await(5, TimeUnit.SECONDS))

        // 3. Stale Account A dispatch arriving during writeLock MUST NOT enter native block
        val staleNativeInvoked = AtomicBoolean(false)
        val staleResult = AtomicReference<String?>(null)
        val staleReader = Thread {
            val res = gate.executeAccountScopedLocked(
                expectedAccountId = "acc-A",
                expectedEpoch = initialEpoch,
                currentActiveAccountIdProvider = { activeAccount.get() },
                onRejected = { "rejected:$it" },
                block = {
                    staleNativeInvoked.set(true)
                    "BUG:stale-entered-rust"
                },
            )
            staleResult.set(res)
        }
        staleReader.start()
        // Wait briefly to confirm staleReader is blocked on readLock while writer holds writeLock
        staleReader.join(60)
        assertTrue("Stale reader must wait on readLock while writeLock is held", staleReader.isAlive)

        // Finish native account mutation & endTransition()
        allowWriterExit.countDown()
        writerThread.join(5000)
        inFlightReader.join(5000)
        staleReader.join(5000)

        assertFalse("Reader and writer MUST NEVER overlap in native section", overlapDetected.get())
        assertFalse("Stale Account A payload MUST NEVER enter native block", staleNativeInvoked.get())
        assertTrue(
            "Stale dispatch must be rejected, got: ${staleResult.get()}",
            staleResult.get()?.startsWith("rejected:") == true,
        )

        // 4. Fresh Account B dispatch with current epoch succeeds cleanly
        val newEpoch = gate.currentEpoch()
        assertTrue(newEpoch > initialEpoch)
        val freshRes = gate.executeAccountScopedLocked(
            expectedAccountId = "acc-B",
            expectedEpoch = newEpoch,
            currentActiveAccountIdProvider = { activeAccount.get() },
            onRejected = { "rejected:$it" },
            block = { "ok:acc-B" },
        )
        assertEquals("ok:acc-B", freshRes)
    }

    @Test
    fun p104ARejectsEpochZeroTransitionInProgressAndAccountMismatchInsideReadLock() {
        val gate = AccountDispatchGate(initialEpoch = 1L)
        val activeAcc = AtomicReference<String?>("acc-A")
        val invoked = AtomicInteger(0)

        // Epoch 0 MUST be rejected
        val r0 = gate.executeAccountScopedLocked(
            expectedAccountId = "acc-A",
            expectedEpoch = 0L,
            currentActiveAccountIdProvider = { activeAcc.get() },
            onRejected = { "rejected:$it" },
            block = {
                invoked.incrementAndGet()
                "ok"
            },
        )
        assertEquals("rejected:Stale account epoch", r0)

        // Account mismatch MUST be rejected
        val rMismatch = gate.executeAccountScopedLocked(
            expectedAccountId = "acc-B",
            expectedEpoch = gate.currentEpoch(),
            currentActiveAccountIdProvider = { activeAcc.get() },
            onRejected = { "rejected:$it" },
            block = {
                invoked.incrementAndGet()
                "ok"
            },
        )
        assertEquals("rejected:Active account mismatch", rMismatch)

        // Signed out MUST be rejected
        activeAcc.set(null)
        val rSignedOut = gate.executeAccountScopedLocked(
            expectedAccountId = "acc-A",
            expectedEpoch = gate.currentEpoch(),
            currentActiveAccountIdProvider = { activeAcc.get() },
            onRejected = { "rejected:$it" },
            block = {
                invoked.incrementAndGet()
                "ok"
            },
        )
        assertEquals("rejected:Signed out", rSignedOut)

        // Active transition depth > 0 MUST reject even when epoch & account match
        activeAcc.set("acc-A")
        val transEpoch = gate.beginTransition()
        try {
            val rInTransition = gate.executeAccountScopedLocked(
                expectedAccountId = "acc-A",
                expectedEpoch = transEpoch,
                currentActiveAccountIdProvider = { activeAcc.get() },
                onRejected = { "rejected:$it" },
                block = {
                    invoked.incrementAndGet()
                    "ok"
                },
            )
            assertEquals("rejected:Account transition in progress", rInTransition)
        } finally {
            gate.endTransition()
        }

        assertEquals("No rejected dispatch may ever invoke native block", 0, invoked.get())
    }

    @Test
    fun p104CNonCancellableAccountMutationAlwaysCompletesReconciliationOnCallerCancel() = runBlocking {
        val gate = AccountDispatchGate(initialEpoch = 1L)
        val transitionMutex = Mutex()
        val nativeAccount = AtomicReference("acc-A")
        val androidAccount = AtomicReference("acc-A")
        val nativeMutated = kotlinx.coroutines.CompletableDeferred<Unit>()
        val reconciliationCompleted = AtomicBoolean(false)

        val callerJob = launch(kotlinx.coroutines.Dispatchers.Default) {
            transitionMutex.withLock {
                withContext(NonCancellable) {
                    gate.beginTransition()
                    try {
                        gate.executeAccountMutationLocked {
                            nativeAccount.set("acc-B")
                            nativeMutated.complete(Unit)
                        }
                        // Suspend point AFTER native mutation where caller is already cancelled
                        delay(40)
                        // Android reconciliation MUST still execute inside NonCancellable!
                        androidAccount.set(nativeAccount.get())
                        gate.markIdentityAuthoritative()
                        reconciliationCompleted.set(true)
                    } finally {
                        gate.endTransition()
                    }
                }
            }
        }

        nativeMutated.await()
        // Cancel caller immediately after native mutation completes
        callerJob.cancel(CancellationException("UI screen closed mid-switch"))
        callerJob.join()

        assertTrue("Android reconciliation MUST complete despite caller cancellation (P1-04-C)", reconciliationCompleted.get())
        assertEquals("acc-B", nativeAccount.get())
        assertEquals("Android activeAccount MUST match native account after cancelled caller", "acc-B", androidAccount.get())
        assertFalse("Transition depth MUST cleanly return to 0 after reconciliation", gate.isTransitionInProgress())
        assertTrue("Authoritative identity MUST be restored after successful reconciliation", gate.isIdentityAuthoritative())
    }

    @Test
    fun p104BAndP111ReconciliationFailureInvalidatesIdentityAndBlocksAllDispatchesUntilAuthoritativeRestore() {
        val gate = AccountDispatchGate(initialEpoch = 1L, initialIdentityAuthoritative = false)
        val cachedAccount = AtomicReference<String?>("acc-A")
        val nativeInvocations = AtomicInteger(0)

        // Before first authoritative auth.get_active_account Ok, dispatch MUST fail closed
        val preAuthRes = gate.executeAccountScopedLocked(
            expectedAccountId = "acc-A",
            expectedEpoch = gate.currentEpoch(),
            currentActiveAccountIdProvider = { cachedAccount.get() },
            onRejected = { "rejected:$it" },
            block = {
                nativeInvocations.incrementAndGet()
                "ok"
            },
        )
        assertEquals("rejected:Account identity unverified", preAuthRes)

        // Authoritative restore for acc-A succeeds
        gate.executeAccountMutationLocked {
            cachedAccount.set("acc-A")
            gate.markIdentityAuthoritative()
        }
        assertTrue(gate.isIdentityAuthoritative())
        val okAccA = gate.executeAccountScopedLocked(
            expectedAccountId = "acc-A",
            expectedEpoch = gate.currentEpoch(),
            currentActiveAccountIdProvider = { cachedAccount.get() },
            onRejected = { "rejected:$it" },
            block = {
                nativeInvocations.incrementAndGet()
                "ok:acc-A"
            },
        )
        assertEquals("ok:acc-A", okAccA)
        assertEquals(1, nativeInvocations.get())

        // Simulate native auth.switch_account -> acc-B succeeding, followed by auth.get_active_account FAILING
        val postSwitchEpoch = gate.beginTransition()
        assertFalse("beginTransition MUST immediately clear identityAuthoritative", gate.isIdentityAuthoritative())
        try {
            gate.executeAccountMutationLocked {
                // Native core is now on acc-B
            }
            // Reconciliation failure: auth.get_active_account returned RpcResult.Err -> clear cached account & invalidate
            gate.executeAccountMutationLocked {
                gate.invalidateIdentity()
                cachedAccount.set(null)
            }
        } finally {
            gate.endTransition()
        }

        assertFalse("endTransition MUST NOT restore identityAuthoritative", gate.isIdentityAuthoritative())
        assertFalse(gate.isTransitionInProgress())
        assertEquals(null, cachedAccount.get())

        // Even with the post-switch epoch and EVEN if a caller somehow supplied a non-null account provider,
        // AccountDispatchGate MUST reject ALL account-scoped dispatches fail-closed!
        val stalePrevAccRes = gate.executeAccountScopedLocked(
            expectedAccountId = "acc-A",
            expectedEpoch = postSwitchEpoch,
            currentActiveAccountIdProvider = { "acc-A" },
            onRejected = { "rejected:$it" },
            block = {
                nativeInvocations.incrementAndGet()
                "BUG:stale-acc-A"
            },
        )
        assertEquals("rejected:Account identity unverified", stalePrevAccRes)

        val clearedCacheRes = gate.executeAccountScopedLocked(
            expectedAccountId = "acc-B",
            expectedEpoch = postSwitchEpoch,
            currentActiveAccountIdProvider = { cachedAccount.get() },
            onRejected = { "rejected:$it" },
            block = {
                nativeInvocations.incrementAndGet()
                "BUG:unverified-acc-B"
            },
        )
        assertEquals("rejected:Account identity unverified", clearedCacheRes)
        assertEquals("No dispatch may execute while identity is unverified", 1, nativeInvocations.get())

        // Authoritative auth.get_active_account Ok(acc-B) finally restores access for acc-B only
        gate.executeAccountMutationLocked {
            cachedAccount.set("acc-B")
            gate.markIdentityAuthoritative()
        }
        assertTrue(gate.isIdentityAuthoritative())

        val okAccB = gate.executeAccountScopedLocked(
            expectedAccountId = "acc-B",
            expectedEpoch = postSwitchEpoch,
            currentActiveAccountIdProvider = { cachedAccount.get() },
            onRejected = { "rejected:$it" },
            block = {
                nativeInvocations.incrementAndGet()
                "ok:acc-B"
            },
        )
        assertEquals("ok:acc-B", okAccB)
        assertEquals(2, nativeInvocations.get())
    }

    @Test
    fun p104BAndP111QuickDropRespondRejectsStaleOrUnboundOriginatingAccountBinding() {
        val gate = AccountDispatchGate(initialEpoch = 1L)
        val activeAcc = AtomicReference<String?>("acc-A")
        val epochA = gate.currentEpoch()
        val nativeRespondCalls = AtomicInteger(0)

        // Pending request captured while Account A was active at epochA
        val cfgA = QuickDropConfig.fromJson(
            org.json.JSONObject(
                """
                {
                  "pending_requests": [
                    {
                      "transfer_id": "tx-incoming-1",
                      "sender_device_id": "mac-1",
                      "sender_device_name": "MacBook",
                      "kind": "file",
                      "file_name": "secret.pdf",
                      "size_bytes": 4096
                    }
                  ]
                }
                """.trimIndent(),
            ),
            originAccountId = "acc-A",
            originAccountEpoch = epochA,
        )
        val pendingReqA = cfgA.pendingRequests.single()
        assertEquals("acc-A", pendingReqA.originAccountId)
        assertEquals(epochA, pendingReqA.originAccountEpoch)

        // Unbound request (blank originAccountId / epoch 0L) MUST fail closed
        val unboundReq = QuickDropPendingRequest(transferId = "tx-unbound")
        val unboundRes = gate.executeAccountScopedLocked(
            expectedAccountId = unboundReq.originAccountId,
            expectedEpoch = unboundReq.originAccountEpoch,
            currentActiveAccountIdProvider = { activeAcc.get() },
            onRejected = { "rejected:$it" },
            block = {
                nativeRespondCalls.incrementAndGet()
                "BUG:unbound"
            },
        )
        assertEquals("rejected:Stale account epoch", unboundRes)

        val blankAccountRes = gate.executeAccountScopedLocked(
            expectedAccountId = "",
            expectedEpoch = epochA,
            currentActiveAccountIdProvider = { activeAcc.get() },
            onRejected = { "rejected:$it" },
            block = {
                nativeRespondCalls.incrementAndGet()
                "BUG:blank-account"
            },
        )
        assertEquals("rejected:Active account mismatch", blankAccountRes)

        // Live Account A response with matching originating (accountId, epoch) succeeds
        val liveOk = gate.executeAccountScopedLocked(
            expectedAccountId = pendingReqA.originAccountId,
            expectedEpoch = pendingReqA.originAccountEpoch,
            currentActiveAccountIdProvider = { activeAcc.get() },
            onRejected = { "rejected:$it" },
            block = {
                nativeRespondCalls.incrementAndGet()
                "ok:respond-A"
            },
        )
        assertEquals("ok:respond-A", liveOk)
        assertEquals(1, nativeRespondCalls.get())

        // Switch active account to acc-B -> stale UI callback holding pendingReqA MUST be rejected
        gate.beginTransition()
        gate.executeAccountMutationLocked {
            activeAcc.set("acc-B")
            gate.markIdentityAuthoritative()
        }
        gate.endTransition()

        val staleAfterSwitch = gate.executeAccountScopedLocked(
            expectedAccountId = pendingReqA.originAccountId,
            expectedEpoch = pendingReqA.originAccountEpoch,
            currentActiveAccountIdProvider = { activeAcc.get() },
            onRejected = { "rejected:$it" },
            block = {
                nativeRespondCalls.incrementAndGet()
                "BUG:stale-respond-under-B"
            },
        )
        assertEquals("rejected:Stale account epoch", staleAfterSwitch)

        // Even if epoch somehow matched, wrong originating accountId MUST still be rejected
        val mismatchAccount = gate.executeAccountScopedLocked(
            expectedAccountId = pendingReqA.originAccountId,
            expectedEpoch = gate.currentEpoch(),
            currentActiveAccountIdProvider = { activeAcc.get() },
            onRejected = { "rejected:$it" },
            block = {
                nativeRespondCalls.incrementAndGet()
                "BUG:account-mismatch"
            },
        )
        assertEquals("rejected:Active account mismatch", mismatchAccount)
        assertEquals("Stale/unbound quickdrop.respond MUST NEVER invoke native block", 1, nativeRespondCalls.get())
    }

    @Test
    fun p1R501FailedAccountMutationWithFailedReconciliationPreservesQuickDropQueueAndBlocksDispatch() {
        val tempRoot = Files.createTempDirectory("qd-r501-preserve").toFile()
        try {
            val store = QuickDropQueueStore(tempRoot)
            val fileJob = store.stageAndEnqueueFile(
                targetDeviceId = "pc-1",
                targetDeviceName = "Workstation",
                displayName = "critical-draft.pdf",
                input = ByteArrayInputStream("precious-unsent-payload".toByteArray(Charsets.UTF_8)),
                accountId = "acc-A",
            )
            val textJob = store.enqueueText(
                targetDeviceId = "pc-1",
                targetDeviceName = "Workstation",
                text = "keep-me-on-reconcile-error",
                displayName = "Note",
                accountId = "acc-A",
            )
            val stagedFile = File(fileJob.stagedFilePath!!)
            assertTrue(stagedFile.exists())

            val gate = AccountDispatchGate(initialEpoch = 1L, initialIdentityAuthoritative = true)
            val cachedAccount = AtomicReference<String?>("acc-A")
            val nativeCalls = AtomicInteger(0)

            // Simulate each of the 4 account mutations (switchAccount, signOut, redeemInvite, leaveInvite)
            // + pollDeviceLogin failing AND subsequent auth.get_active_account reconciliation ALSO failing:
            // _activeAccount becomes null while isIdentityAuthoritative() == false.
            for (mutation in listOf("switchAccount", "signOut", "redeemInvite", "leaveInvite", "pollDeviceLogin")) {
                val prevAccId = "acc-A"
                val epochDuringErr = gate.beginTransition()
                try {
                    gate.executeAccountMutationLocked {
                        // Simulated native mutation RPC returned RpcResult.Err
                    }
                    // Subsequent authoritative reconciliation auth.get_active_account returned RpcResult.Err
                    gate.executeAccountMutationLocked {
                        gate.invalidateIdentity()
                        cachedAccount.set(null)
                    }
                    val action = gate.classifyFailedMutationReconciliation(
                        previousAccountId = prevAccId,
                        reconciledAccountId = cachedAccount.get(),
                    )
                    assertEquals(
                        "Failed $mutation + failed reconciliation MUST NOT treat null as confirmed account switch",
                        AccountDispatchGate.FailedMutationReconciliationAction.UNVERIFIED_PRESERVE_QUEUE,
                        action,
                    )
                    if (action == AccountDispatchGate.FailedMutationReconciliationAction.CONFIRMED_ACCOUNT_CHANGE_CLEAR_QUEUE) {
                        store.clearForAccountChange(keepAccountId = null)
                    }
                } finally {
                    gate.endTransition()
                }

                // Dispatch gate MUST remain fail-closed while identity is unverified
                val dispatchRes = gate.executeAccountScopedLocked(
                    expectedAccountId = "acc-A",
                    expectedEpoch = epochDuringErr,
                    currentActiveAccountIdProvider = { "acc-A" },
                    onRejected = { "rejected:$it" },
                    block = {
                        nativeCalls.incrementAndGet()
                        "BUG"
                    },
                )
                assertEquals("rejected:Account identity unverified", dispatchRes)
            }

            assertEquals("No native dispatch may run while identity is unverified", 0, nativeCalls.get())
            // Reload fresh store from disk to verify persisted jobs & staged files survived untouched!
            val reloadedAfterFailure = QuickDropQueueStore(tempRoot)
            assertEquals(2, reloadedAfterFailure.listJobs("acc-A").size)
            assertTrue("Staged file MUST survive failed mutation + failed reconciliation", stagedFile.exists())
            assertEquals(fileJob.jobId, reloadedAfterFailure.getJob(fileJob.jobId)?.jobId)
            assertEquals(textJob.jobId, reloadedAfterFailure.getJob(textJob.jobId)?.jobId)

            // When authoritative reconciliation later confirms native remained on acc-A -> NO_ACCOUNT_CHANGE
            gate.executeAccountMutationLocked {
                cachedAccount.set("acc-A")
                gate.markIdentityAuthoritative()
            }
            assertEquals(
                AccountDispatchGate.FailedMutationReconciliationAction.NO_ACCOUNT_CHANGE,
                gate.classifyFailedMutationReconciliation("acc-A", cachedAccount.get()),
            )
            assertEquals(2, store.listJobs("acc-A").size)
            assertTrue(stagedFile.exists())

            // Only when authoritative reconciliation CONFIRMS native actually switched to acc-B is cleanup authorized
            gate.beginTransition()
            try {
                gate.executeAccountMutationLocked {
                    cachedAccount.set("acc-B")
                    gate.markIdentityAuthoritative()
                }
                assertEquals(
                    AccountDispatchGate.FailedMutationReconciliationAction.CONFIRMED_ACCOUNT_CHANGE_CLEAR_QUEUE,
                    gate.classifyFailedMutationReconciliation("acc-A", cachedAccount.get()),
                )
                store.clearForAccountChange(keepAccountId = null)
            } finally {
                gate.endTransition()
            }
            assertTrue("Confirmed account change MUST clear old Quick Drop jobs", store.listJobs().isEmpty())
            assertFalse("Confirmed account change MUST delete old staged files", stagedFile.exists())
        } finally {
            tempRoot.deleteRecursively()
        }
    }
}
