<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-card>
    <v-card-title class="d-flex align-center flex-wrap ga-2">
      <span>{{ t('mh.members.title') }}</span>
      <v-spacer />
      <!-- FR-11: server-side search over display name / email / nickname.
           FR-116: a row of its own on a phone, where 260 px beside the
           title left it ~100 px ("Searc"). -->
      <v-text-field
        v-model="gridSearch"
        density="compact"
        hide-details
        clearable
        prepend-inner-icon="mdi-magnify"
        :placeholder="t('mh.members.search')"
        :style="xs ? 'flex: 1 1 100%' : 'max-width: 260px'"
        :class="xs ? 'order-last' : 'flex-grow-0'"
      />
      <v-btn
        icon="mdi-table-cog"
        size="small"
        variant="text"
        :color="colsCustomized ? 'primary' : undefined"
        :title="t('mh.files.columns')"
        :aria-label="t('mh.files.columns')"
        @click="colDialogOpen = true"
      />
      <v-btn
        v-if="canAdd"
        color="primary"
        size="small"
        prepend-icon="mdi-account-plus"
        @click="openAddDialog"
      >
        {{ t('mh.members.add') }}
      </v-btn>
      <span class="text-body-2 text-medium-emphasis">{{ t('mh.members.total', { n: membersStore.total }) }}</span>
    </v-card-title>

    <v-card-text>
      <v-alert
        v-if="membersStore.error"
        type="error"
        variant="tonal"
        closable
        class="mb-4"
        @click:close="membersStore.error = null"
      >
        {{ membersStore.error }}
      </v-alert>

      <p class="text-body-2 text-medium-emphasis mb-4">
        {{ t('mh.members.intro') }}
      </p>

      <v-data-table-server
        v-model:page="gridPage"
        v-model:items-per-page="gridPerPage"
        :headers="effectiveHeaders"
        :items="membersStore.items"
        :items-length="membersStore.total"
        :loading="membersStore.loading"
        :items-per-page-options="[10, 25, 50, 100]"
        density="compact"
        class="members-table"
        :class="{ 'members-table--stacked': xs }"
        item-value="id"
        :mobile="xs"
        @update:options="onGridOptions"
      >
        <!-- FR-120 P4 — on a phone a member is one line: their name and
             2-tier access badge, and a tap opens email, join date and actions. -->
        <template v-if="xs" #item="{ item }">
          <tr class="v-data-table__tr" :class="{ 'stack-open': isOpen(item.id) }">
            <td class="v-data-table__td stack-row">
              <button
                type="button"
                class="stack-toggle"
                :aria-expanded="isOpen(item.id)"
                data-testid="member-row-toggle"
                @click="toggle(item.id)"
              >
                <span class="stack-toggle__text">
                  <span class="font-weight-medium">{{ item.display_name || $t('mh.phone.unknownMember') }}</span>
                </span>
                <v-chip
                  size="x-small"
                  variant="tonal"
                  :color="isSuperAdmin(item) ? 'warning' : undefined"
                  :prepend-icon="isSuperAdmin(item) ? 'mdi-shield-crown-outline' : 'mdi-account-outline'"
                  class="flex-shrink-0"
                  :class="{ 'font-weight-medium': isSuperAdmin(item) }"
                  data-testid="member-tier-chip"
                  :data-tier="isSuperAdmin(item) ? 'super_admin' : 'user'"
                >
                  {{ tierLabel(item) }}
                </v-chip>
                <v-icon size="small" class="flex-shrink-0" aria-hidden="true">
                  {{ isOpen(item.id) ? 'mdi-chevron-up' : 'mdi-chevron-down' }}
                </v-icon>
              </button>
              <div v-if="isOpen(item.id)" class="pb-2" data-testid="member-row-details">
                <div v-if="item.nickname" class="text-caption text-medium-emphasis">{{ item.nickname }}</div>
                <div class="text-body-2 member-email">{{ item.email || '—' }}</div>
                <div class="text-caption text-medium-emphasis">{{ $t('mh.phone.joinedOn', { when: joinedLabel(item.joined_at) }) }}</div>
                <div class="d-flex flex-wrap align-center ga-1 mt-1">
                  <v-btn
                    v-if="canRemoveMember(item)"
                    size="small"
                    variant="text"
                    color="error"
                    :prepend-icon="item.user_id === myUserId ? 'mdi-exit-run' : 'mdi-account-remove'"
                    data-testid="member-remove-btn"
                    @click="askRemove(item)"
                  >
                    {{ item.user_id === myUserId ? $t('mh.members.leave') : $t('mh.members.remove') }}
                  </v-btn>
                  <!-- The tooltip a desktop shows on the crown, as text. -->
                  <span v-else-if="isTenantOwner(item)" class="text-caption text-medium-emphasis" data-testid="member-owner-locked">
                    <v-icon size="small" aria-hidden="true">mdi-crown</v-icon>
                    {{ $t('mh.members.ownerFixed') }}
                  </span>
                </div>
              </div>
            </td>
          </tr>
        </template>
        <template #item.name="{ item }">
          <div class="font-weight-medium">{{ item.display_name || $t('mh.phone.unknownMember') }}</div>
          <div v-if="item.nickname" class="text-caption text-medium-emphasis">
            {{ item.nickname }}
          </div>
        </template>
        <template #item.email="{ item }">
          <span v-if="item.email">{{ item.email }}</span>
          <span v-else class="text-caption text-medium-emphasis">—</span>
        </template>
        <template #item.roles="{ item }">
          <v-chip
            size="x-small"
            variant="tonal"
            :color="isSuperAdmin(item) ? 'warning' : undefined"
            :prepend-icon="isSuperAdmin(item) ? 'mdi-shield-crown-outline' : 'mdi-account-outline'"
            :class="{ 'font-weight-medium': isSuperAdmin(item) }"
            data-testid="member-tier-chip"
            :data-tier="isSuperAdmin(item) ? 'super_admin' : 'user'"
          >
            {{ tierLabel(item) }}
          </v-chip>
        </template>
        <template #item.joined_at="{ item }">
          {{ joinedLabel(item.joined_at) }}
        </template>
        <template #item.actions="{ item }">
          <div class="text-no-wrap">
            <!-- Organization owners cannot be removed (409 server-side); removing
                 YOURSELF is "leave" and kicking others requires KICK_MEMBERS. -->
            <v-btn
              v-if="canRemoveMember(item)"
              size="small"
              variant="text"
              color="error"
              :prepend-icon="item.user_id === myUserId ? 'mdi-exit-run' : 'mdi-account-remove'"
              data-testid="member-remove-btn"
              @click="askRemove(item)"
            >
              {{ item.user_id === myUserId ? t('mh.members.leave') : t('mh.members.remove') }}
            </v-btn>
            <v-tooltip v-else-if="isTenantOwner(item)" :text="t('mh.members.ownerFixed')" location="top">
              <template #activator="{ props: tipProps }">
                <v-icon
                  v-bind="tipProps"
                  size="small"
                  class="ml-2 text-medium-emphasis"
                  data-testid="member-owner-locked"
                >
                  mdi-crown
                </v-icon>
              </template>
            </v-tooltip>
          </div>
        </template>
      </v-data-table-server>
    </v-card-text>
  </v-card>

  <GridColumnPickerDialog
    v-model="colDialogOpen"
    :entries="colEntries"
    @toggle="colToggle"
    @reorder="colReorder"
    @reset="colReset"
  />

  <!-- FR-11: add an existing account by email — no invite round-trip. -->
  <v-dialog v-model="addDialog" max-width="440">
    <v-card>
      <v-card-title>{{ t('mh.members.addTitle') }}</v-card-title>
      <v-card-text>
        <v-alert v-if="addError" type="error" variant="tonal" density="compact" class="mb-4">
          {{ addError }}
        </v-alert>
        <p class="text-body-2 text-medium-emphasis mb-3">
          {{ t('mh.members.addBody') }}
        </p>
        <v-text-field
          v-model="addEmail"
          :label="t('mh.members.email')"
          type="email"
          autofocus
          :rules="[rules.email]"
          @keydown.enter="submitAdd"
        />
      </v-card-text>
      <v-card-actions>
        <v-spacer />
        <v-btn variant="text" @click="addDialog = false">{{ t('common.cancel') }}</v-btn>
        <v-btn color="primary" :loading="addBusy" :disabled="!addEmail" @click="submitAdd">
          {{ t('mh.members.addBtn') }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>

  <ConfirmDialog
    v-model="removeDialog"
    :title="removeTarget?.user_id === myUserId ? t('mh.members.leaveTitle') : t('mh.members.removeTitle')"
    :message="removeMessage"
    confirm-color="error"
    @confirm="doRemove"
  />
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useDisplay } from 'vuetify'
import { useMembersStore, type Member } from '@/stores/members'
import { useTenantStore } from '@/stores/tenant'
import { useAuthStore } from '@/stores/auth'
import { useValidation } from '@/composables/useValidation'
import { PERMISSION_FLAGS, canManageInvites, hasPermission } from '@/utils/permissions'
import { useGridColumns } from '@/composables/useGridColumns'
import { useOpenRows } from '@/composables/useOpenRows'
import GridColumnPickerDialog from '@/components/common/GridColumnPickerDialog.vue'
import ConfirmDialog from '@/components/common/ConfirmDialog.vue'
import { useI18n } from 'vue-i18n'

const { t, locale } = useI18n()

const props = defineProps<{ tenantId: string }>()

const membersStore = useMembersStore()
const tenantStore = useTenantStore()
const auth = useAuthStore()
const { rules } = useValidation()
// FR-116 — below 600 px each member is a stacked row (Vuetify's mobile
// rows, from the same headers).
const { xs } = useDisplay()
// FR-120 P4 — on a phone a member is one line until tapped.
const { isOpen, toggle } = useOpenRows<string>()

const KICK_MEMBERS_BIT = PERMISSION_FLAGS.find((f) => f.key === 'KICK_MEMBERS')?.bit ?? 1 << 4

const myUserId = computed(() => auth.user?.id)
const isSameTenantPerms = computed(
  () => !tenantStore.myPermissionsTenantId || tenantStore.myPermissionsTenantId === props.tenantId,
)
const ownerId = computed(
  () =>
    tenantStore.tenants.find((t) => t.id === props.tenantId)?.owner_id ??
    (tenantStore.current?.id === props.tenantId || !tenantStore.current?.id
      ? tenantStore.current?.owner_id
      : undefined),
)
const canAdd = computed(
  () =>
    auth.isPlatformAdmin ||
    Boolean(auth.user?.is_platform_admin) ||
    (isSameTenantPerms.value && canManageInvites(tenantStore.myPermissions, tenantStore.isOwner)),
)
const canKick = computed(() => {
  if (auth.isPlatformAdmin || auth.user?.is_platform_admin) return true
  if (!isSameTenantPerms.value) return false
  if (tenantStore.isOwner) return true
  if (tenantStore.myPermissions === null) return false
  return hasPermission(tenantStore.myPermissions, KICK_MEMBERS_BIT)
})

// ── grid state (devices-grid kit) ──────────────────────────────────

const gridPage = ref(1)
const gridPerPage = ref(25)
const gridSearch = ref('')
const gridSort = ref<string | undefined>(undefined)
const gridDir = ref<'asc' | 'desc' | undefined>(undefined)

const memberHeaders = computed(() => [
  // Keys double as the server sort keys (name | email | joined_at).
  // Keep `roles` as column key so saved useGridColumns preferences stay intact.
  { title: t('mh.members.col.member'), key: 'name', sortable: true },
  { title: t('mh.members.col.email'), key: 'email', sortable: true },
  { title: t('mh.members.col.access'), key: 'roles', sortable: false },
  { title: t('mh.members.col.joined'), key: 'joined_at', sortable: true },
  { title: t('mh.members.col.actions'), key: 'actions', sortable: false, align: 'end' as const },
])
const colDialogOpen = ref(false)
const {
  effectiveHeaders,
  entries: colEntries,
  toggle: colToggle,
  reorder: colReorder,
  reset: colReset,
  customized: colsCustomized,
} = useGridColumns({
  headers: memberHeaders,
  gridId: 'members',
  scope: () => `${auth.user?.id ?? 'anon'}:${props.tenantId}`,
})

function fetchGrid() {
  void membersStore.fetchMembers(props.tenantId, {
    page: gridPage.value,
    perPage: gridPerPage.value,
    q: gridSearch.value || undefined,
    sort: gridSort.value,
    dir: gridDir.value,
  })
}

/** v-data-table-server fires this once on mount too — it is the grid's ONLY
 *  fetch trigger for page/sort changes (a separate onMounted fetch would
 *  double-load). */
function onGridOptions(opts: {
  page: number
  itemsPerPage: number
  sortBy: Array<{ key: string; order: 'asc' | 'desc' }>
}) {
  gridPage.value = opts.page
  gridPerPage.value = opts.itemsPerPage
  gridSort.value = opts.sortBy[0]?.key
  gridDir.value = opts.sortBy[0]?.order
  fetchGrid()
}

let gridSearchTimer: ReturnType<typeof setTimeout> | undefined
watch(gridSearch, () => {
  if (gridSearchTimer) clearTimeout(gridSearchTimer)
  gridSearchTimer = setTimeout(() => {
    if (gridPage.value !== 1) gridPage.value = 1 // options handler fetches
    else fetchGrid()
  }, 300)
})

/**
 * Authoritative Platform SuperAdmin badge predicate.
 * Strictly follows server-reported `member.is_platform_admin`; only when older
 * servers/mocks omit the field (`undefined`) does it fall back to checking the
 * signed-in platform admin's own row. Ordinary tenant owners and tenant
 * `ADMINISTRATOR` role holders are NEVER classified as Platform SuperAdmin.
 */
function isSuperAdmin(member: Member): boolean {
  if (member.is_platform_admin !== undefined) {
    return Boolean(member.is_platform_admin)
  }
  return Boolean(
    myUserId.value &&
      member.user_id === myUserId.value &&
      (auth.isPlatformAdmin || auth.user?.is_platform_admin),
  )
}

function isTenantOwner(member: Member): boolean {
  if (ownerId.value && member.user_id === ownerId.value) return true
  return Boolean(
    myUserId.value &&
      member.user_id === myUserId.value &&
      isSameTenantPerms.value &&
      tenantStore.isOwner,
  )
}

function canRemoveMember(member: Member): boolean {
  if (isTenantOwner(member)) return false
  if (myUserId.value && member.user_id === myUserId.value) return true
  return canKick.value
}

function tierLabel(member: Member): string {
  return isSuperAdmin(member) ? t('mh.members.tier.superAdmin') : t('mh.members.tier.user')
}

function joinedLabel(iso: string): string {
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleDateString(String(locale.value))
}

// ── add by email (FR-11) ───────────────────────────────────────────

const addDialog = ref(false)
const addEmail = ref('')
const addError = ref<string | null>(null)
const addBusy = ref(false)

function openAddDialog() {
  addEmail.value = ''
  addError.value = null
  addDialog.value = true
}

async function submitAdd() {
  if (!addEmail.value || addBusy.value) return
  addBusy.value = true
  addError.value = null
  try {
    await membersStore.addByEmail(props.tenantId, addEmail.value.trim())
    addDialog.value = false
    fetchGrid()
  } catch (e) {
    addError.value = (e as Error).message
  } finally {
    addBusy.value = false
  }
}

// ── remove / leave (FR-11) ─────────────────────────────────────────

const removeDialog = ref(false)
const removeTarget = ref<Member | null>(null)

const removeMessage = computed(() => {
  const m = removeTarget.value
  if (!m) return ''
  return m.user_id === myUserId.value
    ? t('mh.members.leaveMsg')
    : t('mh.members.removeMsg', { who: m.display_name || m.email || t('mh.members.thisMember') })
})

function askRemove(member: Member) {
  removeTarget.value = member
  removeDialog.value = true
}

async function doRemove() {
  const m = removeTarget.value
  if (!m) return
  try {
    await membersStore.removeMember(props.tenantId, m.user_id)
    fetchGrid()
  } catch (e) {
    membersStore.error = (e as Error).message
  }
}

</script>

<style scoped>
/* Never squeeze the columns into the viewport — cells keep their natural
   width and the WRAPPER scrolls horizontally (house rule: wide tables
   scroll in their own container). FR-116: the desktop layout only — in the
   stacked rows of a phone these rules pushed every value off the edge. */
.members-table :deep(.v-table__wrapper) {
  overflow-x: auto;
}
.members-table:not(.members-table--stacked) :deep(table) {
  width: max-content;
  min-width: 100%;
}
.members-table:not(.members-table--stacked) :deep(th),
.members-table:not(.members-table--stacked) :deep(td) {
  white-space: nowrap;
}
/* FR-116 — a stacked row's value can be one long unbroken token (an email,
   a file name): it wraps rather than widening the row past the screen. */
.members-table--stacked :deep(.v-data-table__td-value) {
  min-width: 0;
  overflow-wrap: anywhere;
}
.member-email {
  overflow-wrap: anywhere;
}
</style>
