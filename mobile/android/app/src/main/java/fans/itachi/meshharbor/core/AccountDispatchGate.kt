package fans.itachi.meshharbor.core

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantReadWriteLock

/**
 * Coordinates native account-changing RPCs (`auth.poll_device_login`, `auth.switch_account`,
 * `auth.sign_out`, `invite.redeem`, `invite.leave`) against account-scoped native dispatches
 * (`quickdrop.send`, `quickdrop.resume_chunks`, `quickdrop.respond`, `clipboard.push`) using
 * a fair `ReentrantReadWriteLock` (`dispatchLock`, P1-04-A, P1-04-B, P1-11).
 *
 * Invariants:
 * - Account-scoped dispatches acquire `dispatchLock.readLock()` directly on `Dispatchers.IO`,
 *   re-validate `!isTransitionInProgress()`, `isIdentityAuthoritative()`,
 *   `expectedEpoch > 0L && currentEpoch == expectedEpoch`, and
 *   `activeAccountId == expectedAccountId` **while holding `readLock`**, and invoke native FFI
 *   before releasing `readLock` in `finally`.
 * - Account-changing RPCs first call [beginTransition] (clearing [identityAuthoritative] to
 *   `false`, incrementing transition depth & monotonic epoch, and cancelling active workers) and
 *   then acquire `dispatchLock.writeLock()` around the native account-mutation RPC, making it
 *   impossible for any stale Quick Drop or clipboard push to enter Rust concurrently with, across,
 *   or after an unreconciled native account change.
 * - [endTransition] NEVER restores [identityAuthoritative]; ONLY an authoritative `RpcResult.Ok`
 *   from `auth.get_active_account` calls [markIdentityAuthoritative].
 */
class AccountDispatchGate(
    initialEpoch: Long = 1L,
    initialIdentityAuthoritative: Boolean = true,
) {
    init {
        require(initialEpoch >= 1L) { "Account epoch must start at >= 1L, got $initialEpoch" }
    }

    val dispatchLock: ReentrantReadWriteLock = ReentrantReadWriteLock(true)

    private val epoch = AtomicLong(initialEpoch)
    private val transitionDepth = AtomicInteger(0)
    private val identityAuthoritative = AtomicBoolean(initialIdentityAuthoritative)
    private val lastVerifiedAccountId = java.util.concurrent.atomic.AtomicReference<String?>(null)
    private val hasVerifiedAccount = AtomicBoolean(false)

    fun currentEpoch(): Long = epoch.get()

    fun isTransitionInProgress(): Boolean = transitionDepth.get() > 0

    fun isIdentityAuthoritative(): Boolean = identityAuthoritative.get()

    fun lastVerifiedAccountId(): String? = lastVerifiedAccountId.get()

    fun hasVerifiedAccount(): Boolean = hasVerifiedAccount.get()

    fun markIdentityAuthoritative() {
        identityAuthoritative.set(true)
    }

    /**
     * Records an authoritatively verified native account identity (`accountId`, or `null` when
     * signed out). Unlike `_activeAccount`, [lastVerifiedAccountId] is NEVER overwritten with
     * `null` on a transient [invalidateIdentity] failure so subsequent reconciliation accurately
     * compares against the last verified account (P1-R5-01).
     */
    fun markIdentityAuthoritative(accountId: String?) {
        lastVerifiedAccountId.set(accountId)
        hasVerifiedAccount.set(true)
        identityAuthoritative.set(true)
    }

    fun invalidateIdentity() {
        identityAuthoritative.set(false)
    }

    fun beginTransition(): Long {
        identityAuthoritative.set(false)
        transitionDepth.incrementAndGet()
        return epoch.incrementAndGet()
    }

    fun bumpEpoch(): Long = epoch.incrementAndGet()

    fun endTransition() {
        transitionDepth.decrementAndGet()
    }

    /**
     * Post-error cleanup classification after a failed account-mutation RPC (`auth.switch_account`,
     * `auth.sign_out`, `invite.redeem`, `invite.leave`, `auth.poll_device_login`) and subsequent
     * authoritative reconciliation attempt (P1-R5-01).
     */
    enum class FailedMutationReconciliationAction {
        /** Identity was authoritatively confirmed to remain on the previous account. */
        NO_ACCOUNT_CHANGE,

        /**
         * Authoritative identity reconciliation failed (`!isIdentityAuthoritative()`): keep the
         * dispatch gate closed and clear in-memory caches/workers, but NEVER destructively delete
         * persisted Quick Drop jobs or staged files because an account change is unconfirmed.
         */
        UNVERIFIED_PRESERVE_QUEUE,

        /**
         * Identity was authoritatively confirmed to have changed from [previousAccountId] to a
         * different [reconciledAccountId], authorizing destructive Quick Drop queue cleanup.
         */
        CONFIRMED_ACCOUNT_CHANGE_CLEAR_QUEUE,
    }

    /**
     * Classifies whether a failed account mutation requires destructive Quick Drop cleanup,
     * fail-safe queue preservation while identity remains unverified, or no cleanup (P1-R5-01).
     */
    fun classifyFailedMutationReconciliation(
        previousAccountId: String?,
        reconciledAccountId: String?,
    ): FailedMutationReconciliationAction = when {
        !identityAuthoritative.get() -> FailedMutationReconciliationAction.UNVERIFIED_PRESERVE_QUEUE
        reconciledAccountId != previousAccountId -> FailedMutationReconciliationAction.CONFIRMED_ACCOUNT_CHANGE_CLEAR_QUEUE
        else -> FailedMutationReconciliationAction.NO_ACCOUNT_CHANGE
    }

    /**
     * Executes an account-changing native RPC while holding `dispatchLock.writeLock()`.
     */
    fun <T> executeAccountMutationLocked(block: () -> T): T {
        val wl = dispatchLock.writeLock()
        wl.lock()
        return try {
            block()
        } finally {
            wl.unlock()
        }
    }

    /**
     * Executes an account-scoped native dispatch while holding `dispatchLock.readLock()`.
     * Re-checks transition depth, authoritative identity state, `expectedEpoch`, and
     * `expectedAccountId` **while holding `readLock`** immediately prior to executing [block].
     */
    fun <T> executeAccountScopedLocked(
        expectedAccountId: String?,
        expectedEpoch: Long?,
        currentActiveAccountIdProvider: () -> String?,
        onRejected: (String) -> T,
        block: () -> T,
    ): T {
        val rl = dispatchLock.readLock()
        rl.lock()
        return try {
            if (transitionDepth.get() > 0) {
                return onRejected("Account transition in progress")
            }
            if (!identityAuthoritative.get()) {
                return onRejected("Account identity unverified")
            }
            val currentEpoch = epoch.get()
            if (expectedEpoch == null || expectedEpoch <= 0L || currentEpoch != expectedEpoch) {
                return onRejected("Stale account epoch")
            }
            val activeAccId = currentActiveAccountIdProvider()
            if (activeAccId.isNullOrBlank()) {
                return onRejected("Signed out")
            }
            if (expectedAccountId.isNullOrBlank() || activeAccId != expectedAccountId) {
                return onRejected("Active account mismatch")
            }
            block()
        } finally {
            rl.unlock()
        }
    }
}
