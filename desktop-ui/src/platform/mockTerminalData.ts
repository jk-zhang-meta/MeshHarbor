// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Rich realistic mock dataset & stateful simulator for Phase 6 Terminal,
 * Fleet Exec Studio, Typed Snippets, Two-Tier Search, Teleport-Style Replay,
 * and Transactional Native Terminal Handoff.
 *
 * Activated strictly in browser preview / Vitest / Playwright mock mode.
 * Supports deterministic URL query toggles (`?mockTerminalScenario=empty|errors|webgl-loss`)
 * and OS platform mode (`?mockOs=macos|windows`).
 */
import type {
  CreateExecJobInput,
  ExecJobView,
  ExecSnippet,
  HandoffTransactionView,
  LaunchNativeHandoffResult,
  NativeTerminalApp,
  NativeTerminalAppOption,
  OpenSessionInput,
  RecordingExportResult,
  ReplaySessionBundle,
  RerunExecJobInput,
  SessionControlOutcome,
  SessionControlRequestInput,
  SessionDirectoryUsage,
  SessionPeekPreview,
  SshSessionSummary,
  TerminalNotifyCompletionInput,
  TerminalNotifyCompletionResult,
  TwoTierSearchResponse,
} from './types'
import { readMockOsOverride } from './mockAdapter'

export type MockTerminalScenario = 'default' | 'empty' | 'errors' | 'webgl-loss'

export function readMockTerminalScenario(): MockTerminalScenario {
  if (typeof window === 'undefined') return 'default'
  try {
    const raw = new URLSearchParams(window.location.search)
      .get('mockTerminalScenario')
      ?.trim()
      .toLowerCase()
    if (raw === 'empty' || raw === 'errors' || raw === 'webgl-loss') return raw
  } catch {
    /* ignore */
  }
  return 'default'
}

export interface MockTerminalState {
  sessions: SshSessionSummary[]
  jobs: ExecJobView[]
  snippets: ExecSnippet[]
  handoffs: Map<string, HandoffTransactionView>
  pinnedMax: number
  notifiedKeys: Set<string>
  nextSeq: number
}

const NOW_BASE = Date.now()

function buildInitialSessions(): SshSessionSummary[] {
  return [
    {
      session_id: '7d1f2a10-4b88-4c11-9e12-100000000001',
      short_id: '7d1f2a10',
      agent_id: '676000000000000000000004',
      host_incarnation: '8a112233-4455-4666-8777-8899aabbcc01',
      device_name: 'siat63',
      device_os: 'Ubuntu 24.04 x86_64',
      name: 'llama-finetune',
      tags: ['gpu', 'train', 'prod'],
      remote_user: 'mlops',
      principal_id: 'alex@meshharbor.dev',
      cwd: '/srv/models/llama-finetune',
      fg_process: 'python train.py',
      process_state: 'running',
      connectivity_state: 'online',
      attachment_state: 'attached',
      recording_state: 'active',
      recording_unavailable_reason: null,
      pinned: true,
      writer_gen: 4,
      writer_device: 'macbook-pro-m4',
      writer_principal: 'alex@meshharbor.dev',
      watcher_count: 1,
      carrier_kind: 'direct',
      carrier_rtt_ms: 14,
      created_at_ms: NOW_BASE - 4_820_000,
      last_activity_ms: NOW_BASE - 2_000,
      duration_secs: 4820,
      exit_code: null,
      cols: 120,
      rows: 34,
      metadata_revision: 9,
      persistence_caps: {
        survives_daemon_restart: 'yes',
        survives_package_upgrade: 'yes',
        survives_user_logout: 'yes',
        survives_host_crash: 'no',
        survives_reboot: 'no',
        detail: 'systemd-run --scope verified (KillMode=process)',
      },
      latency: {
        local_sched_ms: 1.8,
        transport_rtt_ms: 14.2,
        pty_commit_ms: 3.1,
      },
      process_tree: [
        { pid: 4120, ppid: 1, name: 'bash', cmdline: '-bash', cpu_pct: 0.1, rss_mb: 12 },
        {
          pid: 4289,
          ppid: 4120,
          name: 'python',
          cmdline: 'python train.py --bf16 --epochs 8 --ckpt /data/ckpts',
          cpu_pct: 142.4,
          rss_mb: 6840,
        },
        {
          pid: 4312,
          ppid: 4289,
          name: 'pt_data_worker',
          cmdline: 'python -m torch.utils.data.worker --rank 0',
          cpu_pct: 38.2,
          rss_mb: 1420,
        },
      ],
      command_blocks: [
        {
          block_id: 'blk-01',
          provenance: 'ShellReported',
          confidence: 'high',
          command_text: 'nvidia-smi --query-gpu=name,memory.used,utilization.gpu --format=csv',
          cwd: '/srv/models/llama-finetune',
          exit_code: 0,
          started_at_ms: NOW_BASE - 4_800_000,
          ended_at_ms: NOW_BASE - 4_799_600,
          duration_ms: 400,
          replay_offset_ms: 400,
        },
        {
          block_id: 'blk-02',
          provenance: 'ShellReported',
          confidence: 'high',
          command_text: 'pytest tests/test_dataloader.py -q',
          cwd: '/srv/models/llama-finetune',
          exit_code: 0,
          started_at_ms: NOW_BASE - 4_710_000,
          ended_at_ms: NOW_BASE - 4_691_200,
          duration_ms: 18_800,
          replay_offset_ms: 4_200,
        },
        {
          block_id: 'blk-03',
          provenance: 'TerminalMarkerDerived',
          confidence: 'medium',
          command_text: 'python train.py --bf16 --epochs 8 --ckpt /data/ckpts',
          cwd: '/srv/models/llama-finetune',
          exit_code: null,
          started_at_ms: NOW_BASE - 4_620_000,
          ended_at_ms: null,
          duration_ms: 4_620_000,
          replay_offset_ms: 8_600,
        },
      ],
      recording_manifest: {
        session_id: '7d1f2a10-4b88-4c11-9e12-100000000001',
        recording_state: 'active',
        completeness: 'complete',
        unavailable_reason: null,
        pinned: true,
        total_bytes: 2_845_120,
        duration_ms: 14_800,
        cols: 120,
        rows: 34,
        retained_ranges: [
          { start_offset: 0, end_offset: 2_845_120, start_ms: 0, end_ms: 14_800, frame_count: 142 },
        ],
        compaction_gaps: [],
        tail_excerpt: 'epoch=4 step=1840/2400 loss=0.4128 grad_norm=0.72 throughput=41.8k tok/s',
        non_utf8_replacements: 0,
      },
      tail_lines: [
        'mlops@siat63:/srv/models/llama-finetune$ python train.py --bf16 --epochs 8',
        '[rank0] CUDA H100 80GB HBM3 initialized · NCCL Ring Direct 14ms',
        '[epoch 4/8] step 1820/2400 · loss 0.4189 · lr 1.2e-4 · 41.6k tok/s',
        '[epoch 4/8] step 1840/2400 · loss 0.4128 · lr 1.1e-4 · 41.8k tok/s · ckpt saved',
      ],
    },
    {
      session_id: '7d1f2a10-4b88-4c11-9e12-100000000002',
      short_id: 'b4e9c302',
      agent_id: '676000000000000000000005',
      host_incarnation: '8a112233-4455-4666-8777-8899aabbcc02',
      device_name: 'siat64',
      device_os: 'Ubuntu 24.04 x86_64',
      name: 'release-build',
      tags: ['eu', 'build'],
      remote_user: 'deploy',
      principal_id: 'alex@meshharbor.dev',
      cwd: '/opt/meshharbor/workspace',
      fg_process: 'cargo test',
      process_state: 'running',
      connectivity_state: 'online',
      attachment_state: 'detached',
      recording_state: 'compacted',
      recording_unavailable_reason: null,
      pinned: false,
      writer_gen: 2,
      writer_device: 'algorithm-win',
      writer_principal: 'alex@meshharbor.dev',
      watcher_count: 0,
      carrier_kind: 'direct',
      carrier_rtt_ms: 48,
      created_at_ms: NOW_BASE - 1_940_000,
      last_activity_ms: NOW_BASE - 14_000,
      duration_secs: 1940,
      exit_code: null,
      cols: 120,
      rows: 34,
      metadata_revision: 5,
      persistence_caps: {
        survives_daemon_restart: 'yes',
        survives_package_upgrade: 'yes',
        survives_user_logout: 'yes',
        survives_host_crash: 'no',
        survives_reboot: 'no',
        detail: 'Compact VPS envelope (96 MiB ceiling, 128 MiB MHRec ring)',
      },
      latency: {
        local_sched_ms: 2.3,
        transport_rtt_ms: 48.5,
        pty_commit_ms: 4.0,
      },
      process_tree: [
        { pid: 1802, ppid: 1, name: 'zsh', cmdline: '-zsh', cpu_pct: 0.0, rss_mb: 9 },
        {
          pid: 1910,
          ppid: 1802,
          name: 'cargo',
          cmdline: 'cargo test --workspace --locked',
          cpu_pct: 84.5,
          rss_mb: 612,
        },
      ],
      command_blocks: [
        {
          block_id: 'blk-n1',
          provenance: 'ShellReported',
          confidence: 'high',
          command_text: 'git status -sb && cargo test -p meshharbor-cli',
          cwd: '/opt/meshharbor/workspace',
          exit_code: 0,
          started_at_ms: NOW_BASE - 1_920_000,
          ended_at_ms: NOW_BASE - 1_845_000,
          duration_ms: 75_000,
          replay_offset_ms: 600,
        },
        {
          block_id: 'blk-n2',
          provenance: 'ProcessTransitionEstimate',
          confidence: 'low',
          command_text: null,
          cwd: '/opt/meshharbor/workspace',
          exit_code: 137,
          started_at_ms: NOW_BASE - 900_000,
          ended_at_ms: NOW_BASE - 880_000,
          duration_ms: 20_000,
          replay_offset_ms: 5_200,
        },
      ],
      recording_manifest: {
        session_id: '7d1f2a10-4b88-4c11-9e12-100000000002',
        recording_state: 'compacted',
        completeness: 'compacted',
        unavailable_reason: null,
        pinned: false,
        total_bytes: 32_140_800,
        duration_ms: 11_400,
        cols: 120,
        rows: 34,
        retained_ranges: [
          { start_offset: 0, end_offset: 4_194_304, start_ms: 0, end_ms: 3_100, frame_count: 34 },
          {
            start_offset: 18_420_000,
            end_offset: 46_366_496,
            start_ms: 5_200,
            end_ms: 11_400,
            frame_count: 118,
          },
        ],
        compaction_gaps: [
          {
            raw_offset_start: 4_194_304,
            raw_offset_end: 18_420_000,
            reason: 'rotating_tail_compaction',
            dropped_bytes: 14_225_696,
          },
        ],
        tail_excerpt: 'test result: ok. 436 passed; 0 failed · exit 137 on prior stress child',
        non_utf8_replacements: 3,
      },
      tail_lines: [
        'deploy@siat64:/opt/meshharbor/workspace$ cargo test -p meshharbor-cli',
        '   Compiling meshharbor-cli v9.1.0',
        'test result: ok. 436 passed; 0 failed; 0 ignored',
        '[notice] prior child exited with status 137 (literal exit 137)',
      ],
    },
    {
      session_id: '7d1f2a10-4b88-4c11-9e12-100000000003',
      short_id: '9c04e118',
      agent_id: '676000000000000000000006',
      host_incarnation: '8a112233-4455-4666-8777-8899aabbcc03',
      device_name: 'isvoro-hk',
      device_os: 'Ubuntu 22.04 x86_64',
      name: 'control-plane-ops',
      tags: ['hk', 'prod', 'control'],
      remote_user: 'root',
      principal_id: 'alex@meshharbor.dev',
      cwd: '/etc/spdesk-api',
      fg_process: 'journalctl -f',
      process_state: 'running',
      connectivity_state: 'online',
      attachment_state: 'attached',
      recording_state: 'unavailable',
      recording_unavailable_reason: 'zero_local_blob_budget',
      pinned: false,
      writer_gen: 3,
      writer_device: 'macbook-pro-m4',
      writer_principal: 'alex@meshharbor.dev',
      watcher_count: 0,
      carrier_kind: 'direct',
      carrier_rtt_ms: 21,
      created_at_ms: NOW_BASE - 920_000,
      last_activity_ms: NOW_BASE - 5_000,
      duration_secs: 920,
      exit_code: null,
      cols: 120,
      rows: 34,
      metadata_revision: 3,
      persistence_caps: {
        survives_daemon_restart: 'yes',
        survives_package_upgrade: 'yes',
        survives_user_logout: 'yes',
        survives_host_crash: 'no',
        survives_reboot: 'no',
        detail: 'isvoro-hk strict zero local recording blob budget enforced',
      },
      latency: {
        local_sched_ms: 1.5,
        transport_rtt_ms: 21.0,
        pty_commit_ms: 2.8,
      },
      process_tree: [
        { pid: 901, ppid: 1, name: 'bash', cmdline: '-bash', cpu_pct: 0.0, rss_mb: 7 },
        {
          pid: 933,
          ppid: 901,
          name: 'journalctl',
          cmdline: 'journalctl -u spdesk-api -f -n 40',
          cpu_pct: 0.4,
          rss_mb: 24,
        },
      ],
      command_blocks: [
        {
          block_id: 'blk-hk1',
          provenance: 'ShellReported',
          confidence: 'high',
          command_text: 'systemctl status spdesk-api --no-pager',
          cwd: '/etc/spdesk-api',
          exit_code: 0,
          started_at_ms: NOW_BASE - 900_000,
          ended_at_ms: NOW_BASE - 899_700,
          duration_ms: 300,
          replay_offset_ms: 300,
        },
      ],
      recording_manifest: {
        session_id: '7d1f2a10-4b88-4c11-9e12-100000000003',
        recording_state: 'unavailable',
        completeness: 'unavailable',
        unavailable_reason: 'zero_local_blob_budget',
        pinned: false,
        total_bytes: 0,
        duration_ms: 0,
        cols: 120,
        rows: 34,
        retained_ranges: [],
        compaction_gaps: [],
        tail_excerpt: 'zero_local_blob_budget: local recording spooling disabled on isvoro-hk',
        non_utf8_replacements: 0,
      },
      tail_lines: [
        'root@isvoro-hk:/etc/spdesk-api# systemctl status spdesk-api --no-pager',
        '● spdesk-api.service - MeshHarbor Control Plane API (active running)',
        'Dec 29 19:45:02 isvoro-hk spdesk-api: ws_bridge active_streams=2 reserved=524288/16777216',
      ],
    },
    {
      session_id: '7d1f2a10-4b88-4c11-9e12-100000000004',
      short_id: 'e5a21f09',
      agent_id: '676000000000000000000002',
      host_incarnation: '8a112233-4455-4666-8777-8899aabbcc04',
      device_name: 'Algorithm',
      device_os: 'Windows 11 Pro 24H2',
      name: 'conpty-build',
      tags: ['win', 'build'],
      remote_user: 'alex',
      principal_id: 'alex@meshharbor.dev',
      cwd: 'C:\\Work\\MeshHarbor',
      fg_process: 'pwsh.exe',
      process_state: 'exited',
      connectivity_state: 'online',
      attachment_state: 'detached',
      recording_state: 'complete',
      recording_unavailable_reason: null,
      pinned: true,
      writer_gen: 1,
      writer_device: null,
      writer_principal: null,
      watcher_count: 0,
      carrier_kind: 'relay',
      carrier_rtt_ms: 62,
      created_at_ms: NOW_BASE - 7_200_000,
      last_activity_ms: NOW_BASE - 3_600_000,
      duration_secs: 3600,
      exit_code: 0,
      cols: 120,
      rows: 34,
      metadata_revision: 6,
      persistence_caps: {
        survives_daemon_restart: 'yes',
        survives_package_upgrade: 'degraded',
        survives_user_logout: 'unknown',
        survives_host_crash: 'no',
        survives_reboot: 'no',
        detail: 'Win11 24H2 ConPTY parent-job breakaway verified; staging upgrade degraded',
      },
      latency: {
        local_sched_ms: 3.1,
        transport_rtt_ms: 62.4,
        pty_commit_ms: 5.5,
      },
      process_tree: [],
      command_blocks: [
        {
          block_id: 'blk-w1',
          provenance: 'ShellReported',
          confidence: 'high',
          command_text: 'cargo build --release -p meshharbor-desktop',
          cwd: 'C:\\Work\\MeshHarbor',
          exit_code: 0,
          started_at_ms: NOW_BASE - 7_150_000,
          ended_at_ms: NOW_BASE - 7_020_000,
          duration_ms: 130_000,
          replay_offset_ms: 500,
        },
      ],
      recording_manifest: {
        session_id: '7d1f2a10-4b88-4c11-9e12-100000000004',
        recording_state: 'complete',
        completeness: 'complete',
        unavailable_reason: null,
        pinned: true,
        total_bytes: 942_080,
        duration_ms: 9_200,
        cols: 120,
        rows: 34,
        retained_ranges: [
          { start_offset: 0, end_offset: 942_080, start_ms: 0, end_ms: 9_200, frame_count: 68 },
        ],
        compaction_gaps: [],
        tail_excerpt: 'Finished `release` profile [optimized] target(s) in 2m 10s',
        non_utf8_replacements: 0,
      },
      tail_lines: [
        'PS C:\\Work\\MeshHarbor> cargo build --release -p meshharbor-desktop',
        '   Finished `release` profile [optimized] target(s) in 2m 10s',
        'Process exited cleanly (exit 0)',
      ],
    },
    {
      session_id: '7d1f2a10-4b88-4c11-9e12-100000000005',
      short_id: 'f103d8a7',
      agent_id: '676000000000000000000007',
      host_incarnation: '8a112233-4455-4666-8777-8899aabbcc05',
      device_name: 'tokyo-home',
      device_os: 'Ubuntu 24.04 aarch64',
      name: 'ingress-debug',
      tags: ['edge', 'jp'],
      remote_user: 'ops',
      principal_id: 'alex@meshharbor.dev',
      cwd: '/var/log/meshharbor',
      fg_process: 'tcpdump',
      process_state: 'exited',
      connectivity_state: 'offline',
      attachment_state: 'detached',
      recording_state: 'interrupted',
      recording_unavailable_reason: null,
      pinned: false,
      writer_gen: 1,
      writer_device: null,
      writer_principal: null,
      watcher_count: 0,
      carrier_kind: 'offline',
      carrier_rtt_ms: null,
      created_at_ms: NOW_BASE - 14_400_000,
      last_activity_ms: NOW_BASE - 10_800_000,
      duration_secs: 3600,
      exit_code: 137,
      cols: 120,
      rows: 34,
      metadata_revision: 2,
      persistence_caps: {
        survives_daemon_restart: 'yes',
        survives_package_upgrade: 'yes',
        survives_user_logout: 'yes',
        survives_host_crash: 'no',
        survives_reboot: 'no',
      },
      latency: {
        local_sched_ms: null,
        transport_rtt_ms: null,
        pty_commit_ms: null,
      },
      process_tree: [],
      command_blocks: [
        {
          block_id: 'blk-e1',
          provenance: 'ProcessTransitionEstimate',
          confidence: 'medium',
          command_text: 'tcpdump -i wg0 udp port 443 -c 500',
          cwd: '/var/log/meshharbor',
          exit_code: 137,
          started_at_ms: NOW_BASE - 14_350_000,
          ended_at_ms: NOW_BASE - 10_800_000,
          duration_ms: 3_550_000,
          replay_offset_ms: 1_200,
        },
      ],
      recording_manifest: {
        session_id: '7d1f2a10-4b88-4c11-9e12-100000000005',
        recording_state: 'interrupted',
        completeness: 'interrupted',
        unavailable_reason: null,
        pinned: false,
        total_bytes: 412_600,
        duration_ms: 6_400,
        cols: 120,
        rows: 34,
        retained_ranges: [
          { start_offset: 0, end_offset: 412_600, start_ms: 0, end_ms: 6_400, frame_count: 29 },
        ],
        compaction_gaps: [],
        tail_excerpt: 'host went offline · process terminated with exit 137',
        non_utf8_replacements: 0,
      },
      tail_lines: [
        'ops@tokyo-home:/var/log/meshharbor$ tcpdump -i wg0 udp port 443 -c 500',
        'listening on wg0, link-type RAW (Raw IP)',
        'Process exited with code 137 (host currently offline)',
      ],
    },
  ]
}

function buildInitialSnippets(): ExecSnippet[] {
  return [
    {
      id: '33333333-4444-4555-8666-000000000001',
      name: 'Restart Systemd Service',
      description: 'Safely restarts a unit and prints active status without shell interpolation.',
      execution_mode: 'Argv',
      command_template: 'systemctl restart {{unit}}',
      argv: ['systemctl', 'restart', '{{unit}}'],
      tags: ['ops', 'prod'],
      params: [
        {
          name: 'unit',
          label: 'Systemd Unit',
          param_type: 'enum',
          required: true,
          default_value: 'meshharbord.service',
          enum_options: ['meshharbord.service', 'spdesk-api.service', 'nginx.service'],
        },
      ],
      timeout_secs: 60,
      updated_at_ms: NOW_BASE - 86_400_000,
    },
    {
      id: '33333333-4444-4555-8666-000000000002',
      name: 'Deploy Artifact with Registry Token',
      description:
        'Pulls a tagged release using a short-lived AES-256-GCM encrypted secret (15m TTL, never logged).',
      execution_mode: 'ShellTyped',
      command_template: 'mh-deploy --release "$MH_PARAM_RELEASE" --region "$MH_PARAM_REGION" --token "$DEPLOY_API_KEY"',
      tags: ['deploy', 'secret'],
      params: [
        {
          name: 'release',
          label: 'Release Tag',
          param_type: 'string',
          required: true,
          default_value: '9.1.0-rc4',
          env_name: 'MH_PARAM_RELEASE',
        },
        {
          name: 'region',
          label: 'Target Region',
          param_type: 'enum',
          required: true,
          default_value: 'hk',
          enum_options: ['hk', 'nue', 'tokyo', 'us-west'],
          env_name: 'MH_PARAM_REGION',
        },
        {
          name: 'deploy_token',
          label: 'Registry API Secret',
          param_type: 'secret',
          required: true,
          description: 'Stored strictly in encrypted exec_attempt_secrets (15m TTL, zeroized on finish).',
          env_name: 'DEPLOY_API_KEY',
        },
      ],
      timeout_secs: 180,
      updated_at_ms: NOW_BASE - 43_200_000,
    },
    {
      id: '33333333-4444-4555-8666-000000000003',
      name: 'GPU Thermal & ECC Quick Audit',
      description: 'Advanced shell pipeline inspecting GPU temps, memory ECC errors, and active jobs.',
      execution_mode: 'RawShellTemplate',
      command_template:
        'nvidia-smi --query-gpu=index,name,temperature.gpu,utilization.gpu,memory.used --format=csv,noheader | head -n {{max_rows}}',
      tags: ['gpu', 'audit'],
      params: [
        {
          name: 'max_rows',
          label: 'Max GPUs',
          param_type: 'integer',
          required: true,
          default_value: '8',
        },
      ],
      timeout_secs: 45,
      updated_at_ms: NOW_BASE - 12_000_000,
    },
  ]
}

function buildInitialJobs(): ExecJobView[] {
  return [
    {
      job_id: '55555555-6666-4777-8888-000000000001',
      title: 'Fleet Health & Release Rollout Check',
      command_preview: 'mh-deploy --release "9.1.0-rc4" --region "hk" --token [REDACTED]',
      execution_mode: 'ShellTyped',
      snippet_id: '33333333-4444-4555-8666-000000000002',
      snippet_name: 'Deploy Artifact with Registry Token',
      has_secret_params: true,
      public_params: { release: '9.1.0-rc4', region: 'hk' },
      redacted_param_names: ['deploy_token'],
      created_at_ms: NOW_BASE - 180_000,
      created_by: 'alex@meshharbor.dev',
      timeout_secs: 120,
      runs: [
        {
          attempt_id: 'att-01',
          agent_id: '676000000000000000000004',
          device_name: 'siat63',
          device_os: 'Ubuntu 24.04',
          status: 'succeeded',
          exit_code: 0,
          containment_status: 'confirmed_clean',
          output_drain_status: 'complete',
          started_at_ms: NOW_BASE - 179_000,
          ended_at_ms: NOW_BASE - 175_800,
          duration_ms: 3_200,
          chunks: [
            {
              stream: 'stdout',
              stream_offset: 0,
              ts_ms: NOW_BASE - 178_500,
              text: '[deploy] verifying manifest sha256=9a8f...41e2 for release 9.1.0-rc4\n',
            },
            {
              stream: 'stdout',
              stream_offset: 72,
              ts_ms: NOW_BASE - 176_100,
              text: '[deploy] applied cleanly · healthz=200 OK · 8x H100 online\n',
            },
          ],
        },
        {
          attempt_id: 'att-02',
          agent_id: '676000000000000000000005',
          device_name: 'siat64',
          device_os: 'Debian 12',
          status: 'failed',
          exit_code: 1,
          containment_status: 'confirmed_clean',
          output_drain_status: 'incomplete_inherited_fd',
          started_at_ms: NOW_BASE - 179_000,
          ended_at_ms: NOW_BASE - 172_500,
          duration_ms: 6_500,
          error_detail: 'checksum mismatch on mirror; detached helper held stderr fd open (>2000ms drain cap)',
          chunks: [
            {
              stream: 'stdout',
              stream_offset: 0,
              ts_ms: NOW_BASE - 178_000,
              text: '[deploy] downloading bundle from mirror-eu-01...\n',
            },
            {
              stream: 'stderr',
              stream_offset: 0,
              ts_ms: NOW_BASE - 174_900,
              text: 'ERR: sha256 verification failed (expected 9a8f...41e2, got 44bc...09d1)\n',
            },
            {
              stream: 'stderr',
              stream_offset: 72,
              ts_ms: NOW_BASE - 172_500,
              text: '[drain] closed inherited stderr pipe after 2000ms bounded drain\n',
            },
          ],
        },
        {
          attempt_id: 'att-03',
          agent_id: '676000000000000000000002',
          device_name: 'Algorithm',
          device_os: 'Windows 11 24H2',
          status: 'secret_expired',
          exit_code: null,
          containment_status: 'confirmed_clean',
          output_drain_status: 'complete',
          started_at_ms: null,
          ended_at_ms: NOW_BASE - 90_000,
          duration_ms: 0,
          error_detail:
            'secret_expired: encrypted exec_attempt_secrets 15m TTL expired before Windows SYSTEM claim; submit fresh secrets to re-run.',
          chunks: [
            {
              stream: 'stderr',
              stream_offset: 0,
              ts_ms: NOW_BASE - 90_000,
              text: 'REFUSED TO SPAWN: secret_expired (15m TTL elapsed before claim). Re-submit with fresh secret parameter.\n',
            },
          ],
        },
        {
          attempt_id: 'att-04',
          agent_id: '676000000000000000000006',
          device_name: 'isvoro-hk',
          device_os: 'Ubuntu 22.04',
          status: 'unknown',
          exit_code: null,
          containment_status: 'unconfirmed',
          output_drain_status: 'truncated',
          started_at_ms: NOW_BASE - 179_000,
          ended_at_ms: null,
          duration_ms: 42_000,
          error_detail: 'unknown: runner interrupted mid-flight; containment unconfirmed — requires explicit --include-unknown to re-run',
          chunks: [
            {
              stream: 'stdout',
              stream_offset: 0,
              ts_ms: NOW_BASE - 177_000,
              text: '[deploy] draining connections on isvoro-hk...\n',
            },
            {
              stream: 'stderr',
              stream_offset: 0,
              ts_ms: NOW_BASE - 137_000,
              text: '[warn] connection interrupted before terminal exit confirmation (state = unknown)\n',
            },
          ],
        },
        {
          attempt_id: 'att-05',
          agent_id: '676000000000000000000007',
          device_name: 'tokyo-home',
          device_os: 'Ubuntu 24.04',
          status: 'unreachable',
          exit_code: null,
          containment_status: 'confirmed_clean',
          output_drain_status: 'complete',
          started_at_ms: null,
          ended_at_ms: NOW_BASE - 178_000,
          duration_ms: 0,
          error_detail: 'unreachable: target node offline at frozen dispatch cut',
          chunks: [],
        },
      ],
    },
    {
      job_id: '55555555-6666-4777-8888-000000000002',
      title: 'GPU Thermal & ECC Quick Audit',
      command_preview: 'nvidia-smi --query-gpu=index,name,temperature.gpu,utilization.gpu,memory.used --format=csv,noheader | head -n 8',
      execution_mode: 'RawShellTemplate',
      snippet_id: '33333333-4444-4555-8666-000000000003',
      snippet_name: 'GPU Thermal & ECC Quick Audit',
      has_secret_params: false,
      public_params: { max_rows: '8' },
      redacted_param_names: [],
      created_at_ms: NOW_BASE - 960_000,
      created_by: 'alex@meshharbor.dev',
      timeout_secs: 45,
      runs: [
        {
          attempt_id: 'att-10',
          agent_id: '676000000000000000000004',
          device_name: 'siat63',
          device_os: 'Ubuntu 24.04',
          status: 'succeeded',
          exit_code: 0,
          containment_status: 'confirmed_clean',
          output_drain_status: 'complete',
          started_at_ms: NOW_BASE - 959_000,
          ended_at_ms: NOW_BASE - 958_200,
          duration_ms: 800,
          chunks: [
            {
              stream: 'stdout',
              stream_offset: 0,
              ts_ms: NOW_BASE - 958_400,
              text: '0, NVIDIA H100 80GB HBM3, 56, 94 %, 68420 MiB\n1, NVIDIA H100 80GB HBM3, 52, 88 %, 61200 MiB\n',
            },
          ],
        },
      ],
    },
  ]
}

export function createMockTerminalState(): MockTerminalState {
  const scenario = readMockTerminalScenario()
  return {
    sessions: scenario === 'empty' ? [] : buildInitialSessions(),
    jobs: scenario === 'empty' ? [] : buildInitialJobs(),
    snippets: scenario === 'empty' ? [] : buildInitialSnippets(),
    handoffs: new Map(),
    pinnedMax: 200,
    notifiedKeys: new Set(),
    nextSeq: 100,
  }
}

export function buildMockReplayBundle(session: SshSessionSummary): ReplaySessionBundle {
  const isGpu = session.device_name === 'siat63'
  const isCompacted = session.recording_state === 'compacted'
  const events = isGpu
    ? [
        {
          offset_ms: 200,
          raw_offset: 0,
          block_id: 'blk-01',
          data:
            '\x1b]133;A\x07\x1b[1;36mmlops@siat63\x1b[0m:\x1b[1;34m/srv/models/llama-finetune\x1b[0m$ ' +
            '\x1b]133;B\x07nvidia-smi --query-gpu=name,memory.used,utilization.gpu --format=csv\r\n' +
            '\x1b]133;C\x07' +
            '\x1b]52;c;ZXZpbC1jbGlwYm9hcmQ=\x07' + // Intentionally includes OSC 52 to prove restricted sanitizer strips it!
            '\x1b[6n' + // Intentionally includes DSR query to prove sanitizer strips it!
            'name, memory.used [MiB], utilization.gpu [%]\r\n' +
            '\x1b[32mNVIDIA H100 80GB HBM3, 68420 MiB, 94 %\x1b[0m\r\n' +
            'NVIDIA H100 80GB HBM3, 61200 MiB, 88 %\r\n\x1b]133;D;0\x07',
        },
        {
          offset_ms: 4_200,
          raw_offset: 640,
          block_id: 'blk-02',
          data:
            '\r\n\x1b]133;A\x07\x1b[1;36mmlops@siat63\x1b[0m:\x1b[1;34m/srv/models/llama-finetune\x1b[0m$ ' +
            '\x1b]133;B\x07pytest tests/test_dataloader.py -q\r\n\x1b]133;C\x07' +
            '................ \x1b[1;32m[100%]\x1b[0m\r\n16 passed in 18.80s\r\n\x1b]133;D;0\x07',
        },
        {
          offset_ms: 8_600,
          raw_offset: 1_420,
          block_id: 'blk-03',
          data:
            '\r\n\x1b]133;A\x07\x1b[1;36mmlops@siat63\x1b[0m:\x1b[1;34m/srv/models/llama-finetune\x1b[0m$ ' +
            '\x1b]133;B\x07python train.py --bf16 --epochs 8 --ckpt /data/ckpts\r\n\x1b]133;C\x07' +
            '[rank0] CUDA H100 80GB HBM3 initialized · NCCL Ring Direct 14ms\r\n' +
            '[epoch 4/8] step 1820/2400 · loss \x1b[33m0.4189\x1b[0m · lr 1.2e-4 · 41.6k tok/s\r\n' +
            '[epoch 4/8] step 1840/2400 · loss \x1b[32m0.4128\x1b[0m · lr 1.1e-4 · 41.8k tok/s · \x1b[1;32mckpt saved\x1b[0m\r\n',
        },
      ]
    : [
        {
          offset_ms: 400,
          raw_offset: 0,
          block_id: session.command_blocks[0]?.block_id,
          data:
            `\x1b]133;A\x07\x1b[1;36m${session.remote_user}@${session.device_name}\x1b[0m:\x1b[1;34m${session.cwd ?? '~'}\x1b[0m$ ` +
            `\x1b]133;B\x07${session.command_blocks[0]?.command_text ?? 'uname -a'}\r\n\x1b]133;C\x07` +
            session.tail_lines.join('\r\n') +
            '\r\n\x1b]133;D;0\x07',
        },
        ...(isCompacted
          ? [
              {
                offset_ms: 5_200,
                raw_offset: 18_420_000,
                block_id: session.command_blocks[1]?.block_id,
                gap_dropped_bytes: 14_225_696,
                data:
                  '\r\n\x1b[33m[CompactionGap: 13.6 MiB rotated from tail ring; offsets preserved]\x1b[0m\r\n' +
                  'test result: \x1b[1;32mok\x1b[0m. 436 passed; 0 failed · prior worker exit 137\r\n',
              },
            ]
          : []),
      ]

  return {
    session: { ...session },
    manifest: { ...session.recording_manifest },
    events,
  }
}

export function getMockNativeTerminalApps(): NativeTerminalAppOption[] {
  const os = readMockOsOverride() ?? 'macos'
  if (os === 'windows') {
    return [
      { id: 'windows_terminal', label: 'Windows Terminal (wt.exe)', available: true, recommended: true },
      { id: 'conhost', label: 'Windows Console (conhost)', available: true, recommended: false },
      { id: 'powershell', label: 'PowerShell', available: true, recommended: false },
    ]
  }
  return [
    { id: 'ghostty', label: 'Ghostty', available: true, recommended: true },
    { id: 'iterm2', label: 'iTerm2', available: true, recommended: false },
    { id: 'terminal_app', label: 'Terminal.app', available: true, recommended: false },
  ]
}

export function createMockTerminalDomain(getState: () => MockTerminalState, getAuthEpoch: () => number) {
  return {
    async listSessions(): Promise<SshSessionSummary[]> {
      return getState().sessions.map((s) => ({ ...s }))
    },
    async inspectSession(sessionId: string): Promise<SshSessionSummary> {
      const found = getState().sessions.find((s) => s.session_id === sessionId)
      if (!found) throw new Error(`Session ${sessionId} not found`)
      return { ...found }
    },
    async peekSession(sessionId: string): Promise<SessionPeekPreview> {
      const found = getState().sessions.find((s) => s.session_id === sessionId)
      if (!found) throw new Error(`Session ${sessionId} not found`)
      return {
        session_id: found.session_id,
        cwd: found.cwd,
        fg_process: found.fg_process,
        cols: found.cols,
        rows: found.rows,
        captured_at_ms: Date.now(),
        lines: [...found.tail_lines],
      }
    },
    async openSession(input: OpenSessionInput): Promise<SshSessionSummary> {
      const st = getState()
      const seq = ++st.nextSeq
      const suffix = String(seq).padStart(12, '0')
      const sessionId = `7d1f2a10-4b88-4c11-9e12-${suffix}`
      const hostInc = `8a112233-4455-4666-8777-${suffix}`
      const existingOnHost = st.sessions.find((s) => s.agent_id === input.agent_id)
      const deviceName = existingOnHost?.device_name ?? `host-${input.agent_id.slice(-4)}`
      const isZeroBudget = deviceName === 'isvoro-hk'
      const now = Date.now()
      const created: SshSessionSummary = {
        session_id: sessionId,
        short_id: sessionId.slice(0, 8),
        agent_id: input.agent_id,
        host_incarnation: hostInc,
        device_name: deviceName,
        device_os: existingOnHost?.device_os ?? 'Linux x86_64',
        name: input.name?.trim() || `session-${seq}`,
        tags: input.tags ?? [],
        remote_user: input.remote_user?.trim() || 'ops',
        principal_id: 'alex@meshharbor.dev',
        cwd: '~',
        fg_process: input.command?.trim() || 'bash',
        process_state: 'running',
        connectivity_state: 'online',
        attachment_state: 'attached',
        recording_state: input.record_opt_out
          ? 'disabled'
          : isZeroBudget
            ? 'unavailable'
            : 'active',
        recording_unavailable_reason: isZeroBudget ? 'zero_local_blob_budget' : null,
        pinned: false,
        writer_gen: 1,
        writer_device: 'this-desktop',
        writer_principal: 'alex@meshharbor.dev',
        watcher_count: 0,
        carrier_kind: 'direct',
        carrier_rtt_ms: 16,
        created_at_ms: now,
        last_activity_ms: now,
        duration_secs: 1,
        exit_code: null,
        cols: input.initial_cols ?? 120,
        rows: input.initial_rows ?? 34,
        metadata_revision: 1,
        persistence_caps: {
          survives_daemon_restart: 'yes',
          survives_package_upgrade: 'yes',
          survives_user_logout: 'yes',
          survives_host_crash: 'no',
          survives_reboot: 'no',
        },
        latency: { local_sched_ms: 1.6, transport_rtt_ms: 16.0, pty_commit_ms: 2.9 },
        process_tree: [{ pid: 5000 + seq, ppid: 1, name: 'bash', cmdline: '-bash', cpu_pct: 0.1, rss_mb: 11 }],
        command_blocks: [],
        recording_manifest: {
          session_id: sessionId,
          recording_state: input.record_opt_out
            ? 'disabled'
            : isZeroBudget
              ? 'unavailable'
              : 'active',
          completeness: isZeroBudget ? 'unavailable' : 'complete',
          unavailable_reason: isZeroBudget ? 'zero_local_blob_budget' : null,
          pinned: false,
          total_bytes: 0,
          duration_ms: 0,
          cols: input.initial_cols ?? 120,
          rows: input.initial_rows ?? 34,
          retained_ranges: [],
          compaction_gaps: [],
          tail_excerpt: `${input.remote_user || 'ops'}@${deviceName}:~$ `,
          non_utf8_replacements: 0,
        },
        tail_lines: [
          `Connected to ${deviceName} (Direct 16ms · durable pty-host)`,
          `${input.remote_user || 'ops'}@${deviceName}:~$ ${input.command ?? ''}`,
        ],
      }
      st.sessions.unshift(created)
      return { ...created }
    },
    async controlSession(input: SessionControlRequestInput): Promise<SessionControlOutcome> {
      const st = getState()
      const target = st.sessions.find((s) => s.session_id === input.session_id)
      if (!target) throw new Error(`Session ${input.session_id} not found`)
      if (input.action === 'attach') {
        if (target.connectivity_state === 'offline') {
          return {
            ok: false,
            status: 'request_expired',
            message: 'offline_host: target device is currently offline',
          }
        }
        if (target.attachment_state === 'attached' && target.writer_device && target.writer_device !== 'this-desktop') {
          return {
            ok: false,
            status: 'writer_occupied',
            conflict: {
              session_id: target.session_id,
              holder_device: target.writer_device,
              holder_principal: target.writer_principal ?? 'alex@meshharbor.dev',
              writer_gen: target.writer_gen,
              active_binding_connected: true,
              idle_secs: 18,
            },
          }
        }
        target.attachment_state = 'attached'
        target.writer_gen += 1
        target.writer_device = 'this-desktop'
        return {
          ok: true,
          status: 'active',
          writer_gen: target.writer_gen,
          binding_gen: target.writer_gen * 2,
          binding_id: `bind-${target.writer_gen}`,
        }
      }
      if (input.action === 'handoff' || input.action === 'steal') {
        target.attachment_state = 'attached'
        target.writer_gen += 1
        target.writer_device = 'this-desktop'
        return {
          ok: true,
          status: 'active',
          writer_gen: target.writer_gen,
          binding_gen: target.writer_gen * 2 + 1,
          binding_id: `bind-${target.writer_gen}`,
        }
      }
      if (input.action === 'watch') {
        target.watcher_count += 1
        return { ok: true, status: 'watching', writer_gen: target.writer_gen }
      }
      if (input.action === 'detach') {
        target.attachment_state = 'detached'
        target.writer_device = null
        return { ok: true, status: 'detached' }
      }
      if (input.action === 'kill') {
        target.process_state = 'exited'
        target.attachment_state = 'detached'
        target.exit_code = input.force ? 137 : 143
        target.writer_device = null
        return { ok: true, status: 'killed' }
      }
      return { ok: true, status: 'active', writer_gen: target.writer_gen }
    },
    async renameSession(sessionId: string, name: string): Promise<SshSessionSummary> {
      const target = getState().sessions.find((s) => s.session_id === sessionId)
      if (!target) throw new Error('Session not found')
      target.name = name.trim() || null
      target.metadata_revision += 1
      return { ...target }
    },
    async tagSession(sessionId: string, tags: string[]): Promise<SshSessionSummary> {
      const target = getState().sessions.find((s) => s.session_id === sessionId)
      if (!target) throw new Error('Session not found')
      target.tags = tags.slice(0, 8)
      target.metadata_revision += 1
      return { ...target }
    },
    async pinSession(sessionId: string, pinned: boolean): Promise<SshSessionSummary> {
      const st = getState()
      const target = st.sessions.find((s) => s.session_id === sessionId)
      if (!target) throw new Error('Session not found')
      if (pinned && readMockTerminalScenario() === 'errors') {
        throw new Error('PinQuotaExceeded: maximum 200 pinned sessions reached for this tenant')
      }
      target.pinned = pinned
      target.recording_manifest.pinned = pinned
      target.metadata_revision += 1
      return { ...target }
    },
    async deleteSession(sessionId: string): Promise<{ ok: boolean }> {
      const st = getState()
      st.sessions = st.sessions.filter((s) => s.session_id !== sessionId)
      return { ok: true }
    },
    async getUsage(): Promise<SessionDirectoryUsage> {
      const st = getState()
      const live = st.sessions.filter((s) => s.process_state === 'running').length
      const pinned = st.sessions.filter((s) => s.pinned).length
      return {
        accounted_bytes: st.sessions.length * 14_800,
        max_bytes: 128 * 1024 * 1024,
        live_sessions: live,
        total_sessions: st.sessions.length,
        max_sessions: 5_000,
        pinned_sessions: pinned,
        max_pinned_sessions: st.pinnedMax,
        metadata_quota_degraded: false,
      }
    },
    async getReplay(sessionId: string): Promise<ReplaySessionBundle> {
      const target = getState().sessions.find((s) => s.session_id === sessionId)
      if (!target) throw new Error(`Recording for session ${sessionId} not found`)
      return buildMockReplayBundle(target)
    },
    async exportRecording(sessionId: string, format: 'cast' | 'mhrec'): Promise<RecordingExportResult> {
      const target = getState().sessions.find((s) => s.session_id === sessionId)
      if (!target) throw new Error('Session not found')
      const bundle = buildMockReplayBundle(target)
      if (format === 'cast') {
        const header = JSON.stringify({
          version: 2,
          width: target.cols,
          height: target.rows,
          timestamp: Math.floor(target.created_at_ms / 1000),
          title: target.name ?? target.short_id,
        })
        const lines = [
          header,
          ...bundle.events.map((ev) => JSON.stringify([ev.offset_ms / 1000, 'o', ev.data])),
        ].join('\n')
        return {
          format: 'cast',
          filename: `${target.device_name}-${target.short_id}.cast`,
          mime_type: 'application/x-asciicast',
          content_text: lines,
          byte_length: new TextEncoder().encode(lines).byteLength,
          non_utf8_replacements: target.recording_manifest.non_utf8_replacements ?? 0,
          compaction_gaps: target.recording_manifest.compaction_gaps.length,
        }
      }
      const mhrec = JSON.stringify(
        {
          magic: 'MHRC',
          session_id: target.session_id,
          retained_ranges: target.recording_manifest.retained_ranges,
          compaction_gaps: target.recording_manifest.compaction_gaps,
          frames: bundle.events.length,
        },
        null,
        2,
      )
      return {
        format: 'mhrec',
        filename: `${target.device_name}-${target.short_id}.mhrec`,
        mime_type: 'application/octet-stream',
        content_text: mhrec,
        byte_length: new TextEncoder().encode(mhrec).byteLength,
        non_utf8_replacements: 0,
        compaction_gaps: target.recording_manifest.compaction_gaps.length,
      }
    },
    async searchSessions(query: string): Promise<TwoTierSearchResponse> {
      const q = query.trim().toLowerCase()
      const sessions = getState().sessions
      if (!q || readMockTerminalScenario() === 'empty') {
        return {
          query,
          hits: [],
          coverage: {
            searched_nodes: 4,
            offline_nodes: 1,
            timed_out_nodes: 0,
            truncated: false,
            elapsed_ms: 42,
          },
        }
      }
      const hits: TwoTierSearchResponse['hits'] = []
      for (const s of sessions) {
        for (const blk of s.command_blocks) {
          const text = blk.command_text ?? ''
          if (text.toLowerCase().includes(q) || s.device_name.toLowerCase().includes(q)) {
            hits.push({
              hit_id: `hit-${s.short_id}-${blk.block_id}`,
              session_id: s.session_id,
              device_name: s.device_name,
              session_name: s.name,
              tier: 'metadata',
              matched_at_ms: blk.started_at_ms,
              replay_offset_ms: blk.replay_offset_ms ?? 0,
              line_excerpt: text || '(process transition block)',
              highlight_term: query.trim(),
              command_text: blk.command_text,
              exit_code: blk.exit_code,
            })
          }
        }
        for (const line of s.tail_lines) {
          if (line.toLowerCase().includes(q)) {
            hits.push({
              hit_id: `hit-rec-${s.short_id}-${hits.length}`,
              session_id: s.session_id,
              device_name: s.device_name,
              session_name: s.name,
              tier: 'recording',
              matched_at_ms: s.last_activity_ms,
              replay_offset_ms: 4_200,
              line_excerpt: line,
              highlight_term: query.trim(),
              exit_code: s.exit_code,
            })
          }
        }
      }
      return {
        query,
        hits: hits.slice(0, 50),
        coverage: {
          searched_nodes: 4,
          offline_nodes: 1,
          timed_out_nodes: q.includes('timeout') ? 1 : 0,
          truncated: hits.length > 50,
          elapsed_ms: 118,
        },
      }
    },
    async listNativeApps(): Promise<NativeTerminalAppOption[]> {
      return getMockNativeTerminalApps()
    },
    async createNativeHandoff(sessionId: string, expectedWriterGen: number): Promise<HandoffTransactionView> {
      const st = getState()
      const seq = ++st.nextSeq
      const handoffId = `99999999-8888-4777-8666-${String(seq).padStart(12, '0')}`
      const now = Date.now()
      const tx: HandoffTransactionView = {
        handoff_id: handoffId,
        account_epoch: getAuthEpoch(),
        principal_id: 'alex@meshharbor.dev',
        session_id: sessionId,
        expected_writer_gen: expectedWriterGen,
        state: 'pending',
        prepare_expires_at_ms: now + 30_000,
        status_retention_until_ms: now + 300_000,
      }
      st.handoffs.set(handoffId, tx)
      return { ...tx }
    },
    async launchNativeHandoff(
      handoffId: string,
      preferredApp?: NativeTerminalApp,
    ): Promise<LaunchNativeHandoffResult> {
      const st = getState()
      const tx = st.handoffs.get(handoffId)
      const apps = getMockNativeTerminalApps()
      const resolved =
        preferredApp && preferredApp !== 'auto'
          ? preferredApp
          : (apps.find((a) => a.recommended)?.id ?? apps[0]!.id)
      if (tx) {
        tx.state = 'committed'
        tx.new_writer_gen = tx.expected_writer_gen + 1
      }
      return {
        ok: true,
        handoff_id: handoffId,
        launched_app: resolved,
        kept_embedded_writer: false,
      }
    },
    async queryNativeHandoffStatus(handoffId: string): Promise<HandoffTransactionView> {
      const found = getState().handoffs.get(handoffId)
      if (!found) throw new Error(`Handoff ${handoffId} not found`)
      return { ...found }
    },
    async listExecJobs(): Promise<ExecJobView[]> {
      return getState().jobs.map((j) => ({
        ...j,
        runs: j.runs.map((r) => ({ ...r, chunks: [...r.chunks] })),
      }))
    },
    async getExecJobDetail(jobId: string): Promise<ExecJobView> {
      const target = getState().jobs.find((j) => j.job_id === jobId)
      if (!target) throw new Error('Job not found')
      return {
        ...target,
        runs: target.runs.map((r) => ({ ...r, chunks: [...r.chunks] })),
      }
    },
    async getExecJobOutput(jobId: string) {
      const target = getState().jobs.find((j) => j.job_id === jobId)
      if (!target) return []
      return target.runs.flatMap((r) =>
        r.chunks.map((c) => ({
          event: 'output_chunk',
          job_id: target.job_id,
          attempt_id: r.attempt_id,
          agent_id: r.agent_id,
          stream: c.stream,
          stream_offset: c.stream_offset,
          text: c.text,
          ts_ms: c.ts_ms,
        })),
      )
    },
    async createExecJob(input: CreateExecJobInput): Promise<ExecJobView> {
      const st = getState()
      const seq = ++st.nextSeq
      const now = Date.now()
      const jobId = `55555555-6666-4777-8888-${String(seq).padStart(12, '0')}`
      const secretNames = Object.keys(input.secret_params ?? {})
      const runs = input.target_agent_ids.map((agentId, idx) => {
        const sess = st.sessions.find((s) => s.agent_id === agentId)
        const devName = sess?.device_name ?? `node-${agentId.slice(-4)}`
        const isOffline = sess?.connectivity_state === 'offline'
        return {
          attempt_id: `att-${seq}-${idx}`,
          agent_id: agentId,
          device_name: devName,
          device_os: sess?.device_os ?? 'Linux x86_64',
          status: (isOffline ? 'unreachable' : 'succeeded') as ExecJobView['runs'][number]['status'],
          exit_code: isOffline ? null : 0,
          containment_status: 'confirmed_clean' as const,
          output_drain_status: 'complete' as const,
          started_at_ms: isOffline ? null : now,
          ended_at_ms: now + 920 + idx * 180,
          duration_ms: isOffline ? 0 : 920 + idx * 180,
          error_detail: isOffline ? 'unreachable: host offline at frozen target cut' : null,
          chunks: isOffline
            ? []
            : [
                {
                  stream: 'stdout' as const,
                  stream_offset: 0,
                  ts_ms: now + 200,
                  text: `[${devName}] $ ${input.command}\n`,
                },
                {
                  stream: 'stdout' as const,
                  stream_offset: 64,
                  ts_ms: now + 820,
                  text: `[${devName}] ok (mode=${input.execution_mode}, secrets_redacted=${secretNames.length})\n`,
                },
              ],
        }
      })
      const job: ExecJobView = {
        job_id: jobId,
        title: input.title?.trim() || input.command.slice(0, 48),
        command_preview: input.command,
        execution_mode: input.execution_mode,
        snippet_id: input.snippet_id ?? null,
        snippet_name: input.snippet_id
          ? (st.snippets.find((s) => s.id === input.snippet_id)?.name ?? null)
          : null,
        has_secret_params: secretNames.length > 0,
        public_params: { ...(input.public_params ?? {}) },
        redacted_param_names: secretNames,
        created_at_ms: now,
        created_by: 'alex@meshharbor.dev',
        timeout_secs: input.timeout_secs ?? 120,
        runs,
      }
      st.jobs.unshift(job)
      return { ...job, runs: job.runs.map((r) => ({ ...r, chunks: [...r.chunks] })) }
    },
    async cancelExecJob(jobId: string): Promise<ExecJobView> {
      const target = getState().jobs.find((j) => j.job_id === jobId)
      if (!target) throw new Error('Job not found')
      for (const run of target.runs) {
        if (run.status === 'queued' || run.status === 'running') {
          run.status = 'cancelled_before_start'
          run.ended_at_ms = Date.now()
        }
      }
      return { ...target }
    },
    async rerunExecJob(input: RerunExecJobInput): Promise<ExecJobView> {
      const st = getState()
      const orig = st.jobs.find((j) => j.job_id === input.job_id)
      if (!orig) throw new Error('Job not found')
      const rerunStatuses = new Set(['failed', 'timed_out', 'unreachable', 'secret_expired'])
      if (input.include_unknown) rerunStatuses.add('unknown')
      const now = Date.now()
      const freshSecretProvided = Object.keys(input.secret_params ?? {}).length > 0
      const updatedRuns = orig.runs.map((r) => {
        if (!rerunStatuses.has(r.status)) return { ...r, chunks: [...r.chunks] }
        if (r.status === 'secret_expired' && !freshSecretProvided) {
          return {
            ...r,
            chunks: [
              ...r.chunks,
              {
                stream: 'stderr' as const,
                stream_offset: 128,
                ts_ms: now,
                text: 'Refused re-run: secret_expired requires freshly provided secret parameters.\n',
              },
            ],
          }
        }
        return {
          ...r,
          attempt_id: `${r.attempt_id}-r${++st.nextSeq}`,
          status: 'succeeded' as const,
          exit_code: 0,
          containment_status: 'confirmed_clean' as const,
          output_drain_status: 'complete' as const,
          started_at_ms: now,
          ended_at_ms: now + 740,
          duration_ms: 740,
          error_detail: null,
          chunks: [
            ...r.chunks,
            {
              stream: 'stdout' as const,
              stream_offset: 256,
              ts_ms: now + 700,
              text: `[rerun] completed cleanly on ${r.device_name} (exit 0)\n`,
            },
          ],
        }
      })
      orig.runs = updatedRuns
      return { ...orig, runs: orig.runs.map((r) => ({ ...r, chunks: [...r.chunks] })) }
    },
    async listSnippets(): Promise<ExecSnippet[]> {
      return getState().snippets.map((s) => ({ ...s, params: s.params.map((p) => ({ ...p })) }))
    },
    async saveSnippet(snippet: Omit<ExecSnippet, 'id' | 'updated_at_ms'> & { id?: string }): Promise<ExecSnippet> {
      const st = getState()
      const now = Date.now()
      if (snippet.id) {
        const idx = st.snippets.findIndex((s) => s.id === snippet.id)
        if (idx >= 0) {
          const updated: ExecSnippet = { ...snippet, id: snippet.id, updated_at_ms: now }
          st.snippets[idx] = updated
          return { ...updated }
        }
      }
      const created: ExecSnippet = {
        ...snippet,
        id: `33333333-4444-4555-8666-${String(++st.nextSeq).padStart(12, '0')}`,
        updated_at_ms: now,
      }
      st.snippets.unshift(created)
      return { ...created }
    },
    async deleteSnippet(snippetId: string): Promise<{ ok: boolean }> {
      const st = getState()
      st.snippets = st.snippets.filter((s) => s.id !== snippetId)
      return { ok: true }
    },
    async notifyCompletion(input: TerminalNotifyCompletionInput): Promise<TerminalNotifyCompletionResult> {
      const qualifies = input.force || input.duration_ms >= 60_000 || (input.exit_code !== null && input.exit_code !== 0)
      if (!qualifies) {
        return { dispatched: false, deduplicated: false, skipped_below_threshold: true }
      }
      const st = getState()
      if (st.notifiedKeys.has(input.dedup_key)) {
        return { dispatched: false, deduplicated: true, skipped_below_threshold: false }
      }
      st.notifiedKeys.add(input.dedup_key)
      return { dispatched: true, deduplicated: false, skipped_below_threshold: false }
    },
  }
}
