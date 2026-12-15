<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-theme-provider theme="light">
    <div class="legal-page">
      <v-container class="legal-container py-6 py-md-12 px-4 px-md-6">
        <router-link to="/landing" class="text-body-2 text-primary text-decoration-none d-inline-flex align-center mb-6">
          <v-icon size="small" class="mr-1">mdi-arrow-left</v-icon>
          {{ t('mh.legal.backHome') }}
        </router-link>

        <h1 class="text-h4 text-md-h3 font-weight-bold mb-2">{{ t('mh.legal.privacyTitle') }}</h1>
        <p class="text-body-2 legal-muted mb-8">{{ t('mh.legal.lastUpdatedNov2026') }}</p>

        <template v-if="isZh">
          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">1. 引言</h2>
            <p class="text-body-1 legal-muted mb-4">
              MeshHarbor（“MeshHarbor”、“我们”）由 <strong>G ROX EOOD</strong> 运营，并作为本政策所述数据处理活动的数据控制者——完整公司主体信息请见我们的<router-link to="/imprint" class="text-primary">法律声明与主体信息</router-link>。本政策说明当您使用
              <a href="https://meshharbor.itachi.fans" class="text-primary">meshharbor.itachi.fans</a> 时，我们收集哪些信息、为何收集，以及我们有意不收集哪些信息。
            </p>
            <p class="text-body-1 legal-muted">
              MeshHarbor 集成了<strong>远程桌面</strong>（支持点对点文件传输与设备端录屏）、<strong>私有加密组网</strong>（支持隧道、子网路由、出口节点与 SSH）以及 <strong>GPU/NPU 集群监控</strong>。不同功能会产生不同的运行元数据；建议优先阅读第 3 节，其中列出了永远不会到达我们服务器的数据类别。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">2. 我们收集的信息</h2>

            <h3 class="text-h6 font-weight-bold mb-2">2.1 账户信息</h3>
            <p class="text-body-1 legal-muted mb-4">
              当您创建账户时，我们会收集您的电子邮箱地址、显示名称、用户名，以及您可选提供的头像链接。这些信息用于为您提供平台访问权限，并在您的工作空间内标识您的身份。
            </p>

            <h3 class="text-h6 font-weight-bold mb-2">2.2 组织与工作空间数据</h3>
            <p class="text-body-1 legal-muted mb-4">
              我们会收集与您创建或加入的组织（工作空间）相关的数据，包括工作空间名称、设置、成员角色、逻辑网络分区定义、访问控制规则以及邀请链接。
            </p>

            <h3 class="text-h6 font-weight-bold mb-2">2.3 第三方登录提供商数据</h3>
            <p class="text-body-1 legal-muted mb-4">
              当您通过 Google 或其他已配置的 OAuth 提供商登录时，我们会从相应提供商接收您的电子邮箱地址、显示名称和头像。我们不会接收或存储您在这些第三方服务上的密码，且仅将这些信息用于创建与验证您的 MeshHarbor 账户。若某提供商未确认该邮箱已经过验证，我们会单独记录该声明，不会将其视为对该邮箱所有权的证明。
            </p>

            <h3 class="text-h6 font-weight-bold mb-2">2.4 您注册的设备</h3>
            <p class="text-body-1 legal-muted mb-4">
              当您注册一台设备时，我们会保存该设备的记录，以便在私有网络中寻址并在工作空间中展示：包括机器标识符、您设置的设备名称、操作系统、Agent 版本、私有网络分配地址、加密网络公钥、注册及拥有该设备的用户，以及安装方式（通过安装向导、安装脚本或手动安装，以及面向整机还是单用户）。Agent 会定期上报状态以显示设备是否在线，同时上报能力信息（例如支持的视频编码器与显示器），以及在启用 GPU/NPU 监控时上报硬件利用率与告警遥测数据。
            </p>

            <h3 class="text-h6 font-weight-bold mb-2">2.5 网络与连接数据</h3>
            <p class="text-body-1 legal-muted mb-4">
              为了尽可能在两台设备之间建立直连，Agent 与我们的服务器会交换候选网络地址（包括公网与局域网 IP 地址及端口）以及路径连通性测量结果。我们会保留连接诊断信息（所选路由、延迟、丢包、是否需要中继）以维护网络运行和排查故障。对于远程桌面会话，我们还会在会话记录中标注其使用的路径类型（直连、经由中继或经由私有组网），并按天、以匿名汇总方式统计各路径会话数量以衡量远控质量。这些均为连接元数据，不包含连接内容本身。
            </p>

            <h3 class="text-h6 font-weight-bold mb-2">2.6 访问与审计记录</h3>
            <p class="text-body-1 legal-muted mb-4">
              由于本平台授予对真实设备的访问权限，我们会记录访问<em>事件</em>供您审计：包括谁对哪台设备发起了远程桌面会话；谁执行了命令或请求了 SSH 会话，以及该请求是被允许还是被拒绝；谁打开了隧道；以及工作空间内的管理变更。设备端也可额外上报其自身视角下的会话活动（例如打开了终端、发生了文件传输、某条端口转发被允许或拒绝），这些记录会与服务端记录分开存储，因为设备自报与服务端裁决属于不同性质的证据。命令文本在离开设备前会经过截断与脱敏过滤，以尽量去除凭据信息。
            </p>

            <h3 class="text-h6 font-weight-bold mb-2">2.7 诊断、崩溃报告与日志</h3>
            <p class="text-body-1 legal-muted mb-4">
              若 Agent 发生崩溃，它可能会向我们发送包含崩溃原因、Agent 版本、操作系统、设备主机名、进程 ID 以及一小段末尾日志的报告。您也可以在反馈问题时主动上传 Agent 日志。Agent 日志仅描述软件自身行为（连接、错误、决策），不会记录您在会话内部的操作内容。
            </p>

            <h3 class="text-h6 font-weight-bold mb-2">2.8 通知与电子邮件</h3>
            <p class="text-body-1 legal-muted mb-4">
              若您开启浏览器推送通知，我们会保存浏览器颁发的推送订阅信息以便投递通知。我们会通过邮件投递服务商发送服务类邮件（账号验证、邀请以及安全或 GPU 告警通知）。
            </p>

            <h3 class="text-h6 font-weight-bold mb-2">2.9 安装诊断与会话体验反馈</h3>
            <p class="text-body-1 legal-muted mb-4">
              仅当您在安装向导首页主动勾选时，安装向导才会发送<strong>匿名安装诊断</strong>；该选项默认不勾选，也不会为下次运行记住状态。勾选后，向导会为安装的每个步骤发送一条记录：步骤名称、结果（通过、失败或取消）、耗时、失败时的固定错误码、操作系统类别和向导版本，并关联该次运行的随机标识符。这些记录仅发往您注册接入的服务器：自托管服务器自行接收，不会向我们发送任何数据。
            </p>
            <p class="text-body-1 legal-muted mb-4">
              在持续 30 秒及以上的远程桌面会话结束后，查看器可能会询问体验评价：点赞或点踩，以及可选的一或多个固定原因标签（卡顿、画面、鼠标或键盘、无法连接、其他）。该提示<strong>每天最多出现一次</strong>，您可随时关闭，且不含自由文本输入框。自托管服务器仅在本地保存评价，不向我们传输，其管理员也可完全关闭此询问。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">3. 我们有意不接触的数据</h2>
            <p class="text-body-1 legal-muted mb-4">
              本节是本政策中最核心的部分——它是产品的架构设计属性，而不仅仅是对我们主观意图的承诺。
            </p>
            <p class="text-body-1 legal-muted mb-2">
              对于远程桌面、SSH 与私有组网，<strong>我们的服务器仅负责协调连接建立，不承载可读内容数据</strong>。两台设备交换彼此寻址所需的信息后直接通信；当防火墙等限制导致无法直连时，流量会回退至中继节点，而中继节点仅转发两端设备间已端到端加密的数据。具体而言，我们不会接收：
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-4">
              <li class="mb-1">远程桌面会话内容——您看到的屏幕画面，或您发送的键盘与鼠标输入</li>
              <li class="mb-1">屏幕录像——直接在设备端录制，下载时以点对点方式传输，绝不存储在服务器上</li>
              <li class="mb-1">您在 SSH 或远程终端会话中输入的任何内容或终端输出</li>
              <li class="mb-1">通过远程控制或私有网络在设备间传输的文件</li>
              <li class="mb-1">经由隧道、子网路由器或出口节点转发的流量内容</li>
              <li class="mb-1">会话期间同步的剪贴板内容</li>
            </ul>
            <p class="text-body-1 legal-muted">
              即便我们运营信令服务，我们也有意不在服务器端录制会话内容：服务端录制终端或画面意味着将操作员键入的一切（包括密码）传出受控机器，而避免这一点正是本架构的设计初衷。我们保留的仅为第 2.5 节和第 2.6 节所述的<em>元数据</em>：会话在何时、在谁与哪台设备之间发生。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">4. Cookie 与本地存储</h2>
            <p class="text-body-1 legal-muted mb-4">
              您的浏览器登录会话保存在 <strong>JavaScript 无法读取的 Cookie</strong>（<code>HttpOnly</code> Cookie）中，并通过 HTTPS 传输。这是有意为之的安全设计：任何可被页面脚本读取的会话令牌都可能被跨站脚本漏洞窃取，因此我们不将凭据暴露给脚本。
            </p>
            <p class="text-body-1 legal-muted">
              浏览器本地存储（Local Storage）仅保存非凭据类的界面便利信息——例如标记您当前看似已登录以便渲染正确页面的提示位，以及语言、表格列显示等界面偏好。我们还会维持一条 WebSocket 连接用于实时设备状态、信令与通知。我们不使用第三方追踪 Cookie。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">5. 我们如何使用您的信息</h2>
            <p class="text-body-1 legal-muted mb-2">我们将收集到的信息用于：</p>
            <ul class="text-body-1 legal-muted ml-6 mb-2">
              <li class="mb-1">提供、维护和改进 MeshHarbor 平台</li>
              <li class="mb-1">验证您的身份并管理您的账户</li>
              <li class="mb-1">在您的设备之间建立连接并通过私有网络路由流量</li>
              <li class="mb-1">执行您配置的访问控制规则，并为您提供可追溯的访问审计记录</li>
              <li class="mb-1">提供 GPU/NPU 集群遥测数据并投递您配置的告警</li>
              <li class="mb-1">发送与服务相关的通知（例如账号验证、安全告警）</li>
              <li class="mb-1">诊断故障、监控性能与可靠性以及识别滥用行为</li>
              <li class="mb-1">履行适用法律法规规定的义务</li>
            </ul>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">6. 数据共享与披露</h2>
            <p class="text-body-1 legal-muted mb-2">
              我们不会出售您的个人数据。我们仅在以下情形共享您的信息：
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-2">
              <li class="mb-1"><strong>与工作空间成员共享：</strong>您的个人资料对同一工作空间的成员可见；设备名称、在线状态、GPU 遥测与审计记录按工作空间角色和权限向相应成员展示。</li>
              <li class="mb-1"><strong>在您自己的设备之间共享：</strong>同一私有网络中的设备会获知彼此的网络地址与公钥，这是组网运行所必需的。</li>
              <li class="mb-1"><strong>服务提供商：</strong>在已配置的情况下，通过受数据处理协议约束的邮件投递服务商发送服务邮件，以及通过基础设施服务商提供托管服务。</li>
              <li class="mb-1"><strong>法律要求：</strong>在法律、法规、司法程序或政府主管机关依法要求时披露相关信息。请注意，对于会话与网络内容本身，我们无可披露的数据——详见第 3 节。</li>
              <li class="mb-1"><strong>业务转让：</strong>如发生合并、收购或资产出售，您的数据可能会作为交易的一部分一并转移。</li>
            </ul>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">7. 数据保留期限</h2>
            <p class="text-body-1 legal-muted mb-2">
              在您的账户处于活跃状态期间，我们会保留您的账户数据。除此之外：
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-2">
              <li class="mb-1">访问与审计记录（远程会话、配置与隧道变更、SSH 授权决策及设备上报活动）在写入 <strong>90 天</strong>后自动删除；命令执行审计记录在写入 <strong>30 天</strong>后自动删除；对等中继（Peer Relay）决策审计记录在写入 <strong>14 天</strong>后自动删除。</li>
              <li class="mb-1">远程桌面会话本身的记录（谁在何时控制了哪台设备、持续时长、连接质量及网络路径类型）在会话开始 <strong>25 个月</strong>后自动删除；由此派生的匿名每日汇总计数不包含任何个人标识并会被保留。</li>
              <li class="mb-1">短期运行数据（如 Agent 诊断日志与分钟级主机/GPU 原始遥测）在写入 <strong>3 天</strong>后自动删除（其余短期连接诊断通常在 <strong>7 天</strong>内清除）；崩溃报告（第 2.7 节）在收到 <strong>30 天</strong>后自动删除。</li>
              <li class="mb-1">注册令牌及类似一次性凭据会在数分钟至数小时内过期。管理员签发令牌及设备是否使用的记录（绝不包含令牌本身）在 <strong>90 天</strong>后自动删除。</li>
              <li class="mb-1">经您同意发送的安装诊断（第 2.9 节）在写入 <strong>90 天</strong>后自动删除。</li>
              <li class="mb-1">您在查看器中提交的远程桌面体验评价（第 2.9 节）保留 <strong>25 个月</strong>，并在账户删除时一并清除。</li>
            </ul>
            <p class="text-body-1 legal-muted">
              上述清理均由数据库本身自动强制执行，而非依赖人工流程。当您删除账户时，除非法律另有保留要求，我们将在 30 天内删除您的个人数据。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">8. 数据安全</h2>
            <p class="text-body-1 legal-muted">
              我们采取行业标准的安全措施，包括全程加密传输（TLS/HTTPS）、安全 WebSocket、加密媒体流、私有网络设备间现代加密协议、经签名校验的 Agent 更新以及默认拒绝的访问控制机制。对设备的访问由多层独立闸门把控，其中最后一道开关保存在设备本地：默认情况下我们的服务器无权修改该开关，因此即便服务端遭到入侵也不会自动放开设备访问。设备管理员可以选择将该开关委托给服务端远程管理，但这完全由其主动决定，默认关闭。尽管我们竭力保护您的信息安全，但任何电子传输或存储方式都无法保证 100% 绝对安全。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">9. 您的权利（GDPR 及全球隐私法）</h2>
            <p class="text-body-1 legal-muted mb-2">
              根据您所在的司法管辖区，您可能对个人数据享有以下权利：
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-2">
              <li class="mb-1"><strong>访问权：</strong>请求获取我们所持有的关于您个人数据的副本。</li>
              <li class="mb-1"><strong>更正权：</strong>请求更正不准确或不完整的个人数据。</li>
              <li class="mb-1"><strong>删除权：</strong>请求删除您的个人数据（“被遗忘权”）。</li>
              <li class="mb-1"><strong>数据可携权：</strong>请求以机器可读格式获取您的个人数据副本。</li>
              <li class="mb-1"><strong>限制处理权：</strong>请求限制我们处理您数据的方式。</li>
              <li class="mb-1"><strong>反对权：</strong>针对特定目的的数据处理提出反对。</li>
              <li class="mb-1"><strong>撤回同意权：</strong>对于基于您的同意进行的处理，您可随时撤回同意。</li>
            </ul>
            <p class="text-body-1 legal-muted">
              如需行使上述任何权利，请致信
              <a href="mailto:privacy@meshharbor.itachi.fans" class="text-primary">privacy@meshharbor.itachi.fans</a>，我们将在 30 天内答复。您也有权向数据保护监管机构投诉——在保加利亚为个人数据保护委员会（Commission for Personal Data Protection）。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">10. 未成年人隐私</h2>
            <p class="text-body-1 legal-muted">
              MeshHarbor 不面向 16 周岁以下人士。我们不会有意收集儿童的个人数据。若我们发现无意中收集了未满 16 周岁儿童的数据，将尽快采取措施予以删除。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">11. 政策变更</h2>
            <p class="text-body-1 legal-muted">
              我们可能会不时更新本隐私政策。如有重大变更，我们将在本页面发布更新后的政策并修订“最后更新”日期。变更生效后您继续使用 MeshHarbor，即视为您接受更新后的政策。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">12. 联系我们</h2>
            <p class="text-body-1 legal-muted">
              如您对本隐私政策或我们的数据实践有任何疑问或关切，请通过以下方式联系我们：
            </p>
            <p class="text-body-1 legal-muted mt-2">
              <strong>电子邮箱：</strong> <a href="mailto:privacy@meshharbor.itachi.fans" class="text-primary">privacy@meshharbor.itachi.fans</a>
            </p>
            <p class="text-body-1 legal-muted mt-2">
              数据控制者为 <strong>G ROX EOOD</strong>，注册于保加利亚商业登记处，统一识别码 UIC 205174895，注册地址为 Plovdivska 110, 4400 Pazardzhik, Bulgaria，法定代表人为经理 Goran Jovanov。完整公司信息请参阅<router-link to="/imprint" class="text-primary">法律声明与主体信息</router-link>。
            </p>
          </section>
        </template>

        <template v-else>
          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">1. Introduction</h2>
            <p class="text-body-1 legal-muted mb-4">
              MeshHarbor ("MeshHarbor," "we," "us," or "our") is operated by <strong>G ROX EOOD</strong>, which is the
              data controller for the processing described here — see our
              <router-link to="/imprint" class="text-primary">Imprint</router-link> for full company details.
              This policy explains what we collect, why, and what we deliberately do not collect, when you use
              <a href="https://meshharbor.itachi.fans" class="text-primary">meshharbor.itachi.fans</a>.
            </p>
            <p class="text-body-1 legal-muted">
              MeshHarbor combines <strong>remote desktop</strong> (with peer-to-peer file transfer and device-side
              screen recording), a <strong>private encrypted mesh network</strong> (with tunnels, subnet routers, exit
              nodes and SSH), and <strong>GPU/NPU fleet monitoring</strong>. Each collects different operational
              metadata, and section 3 is the one worth reading first — it describes the categories of data that never
              reach us at all.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">2. Information We Collect</h2>

            <h3 class="text-h6 font-weight-bold mb-2">2.1 Account Information</h3>
            <p class="text-body-1 legal-muted mb-4">
              When you create an account, we collect your email address, display name, username, and optionally a
              profile avatar. This information is necessary to provide you with access to the platform and to
              identify you within your workspaces.
            </p>

            <h3 class="text-h6 font-weight-bold mb-2">2.2 Tenant and Workspace Data</h3>
            <p class="text-body-1 legal-muted mb-4">
              We collect data related to the tenants (workspaces) you create or join, including workspace names,
              settings, membership roles, network zone definitions, access-control rules, and invite links.
            </p>

            <h3 class="text-h6 font-weight-bold mb-2">2.3 Sign-In Provider Data</h3>
            <p class="text-body-1 legal-muted mb-4">
              When you sign in using Google or another configured OAuth provider, we receive your email address,
              display name, and profile picture from the respective provider. We do not receive or store your
              passwords from these services. We use this information solely to create and authenticate your MeshHarbor
              account. Where a provider does not confirm that it has verified an email address, we record the claim
              separately and do not treat it as proof of ownership of that address.
            </p>

            <h3 class="text-h6 font-weight-bold mb-2">2.4 Devices You Enroll</h3>
            <p class="text-body-1 legal-muted mb-4">
              When you enroll a device, we store a record of it so it can be addressed on your private network and
              shown in your workspace: a machine identifier, the device name you choose, its operating system,
              the agent version, its assigned address on the private network, its public key for the encrypted
              network, which user enrolled and owns it, and how it was installed (the setup wizard, an install
              script or by hand, and for the whole machine or one user). The agent reports periodic status so the workspace can
              show whether a device is online, together with capability information (for example which video
              encoders and displays it has) and, where GPU/NPU monitoring is enabled for a server, hardware utilization
              and alert telemetry.
            </p>

            <h3 class="text-h6 font-weight-bold mb-2">2.5 Network and Connection Data</h3>
            <p class="text-body-1 legal-muted mb-4">
              To connect two devices directly wherever possible, the agent and our servers exchange candidate
              network addresses — including public and local IP addresses and ports — and measurements about which
              paths work. We keep connection diagnostics (which route was chosen, latency, packet loss, whether a
              relay was needed) to operate the network and to investigate faults. For a remote-desktop session we
              also note the kind of path it used — direct, through a relay, or through the private network — with
              the session's own record, and we count sessions by path, per day and without naming anyone, to
              measure remote-desktop quality. This is metadata about connections; it is not the contents of them.
            </p>

            <h3 class="text-h6 font-weight-bold mb-2">2.6 Access and Audit Records</h3>
            <p class="text-body-1 legal-muted mb-4">
              Because this platform grants access to real machines, we record access <em>events</em> so that you can
              audit them: who started a remote-desktop session and against which device; who ran a command or
              requested an SSH session and whether it was permitted or refused; who opened a tunnel; and
              administrative changes within a workspace. Devices may additionally report their own account of a
              session (that a shell opened, that a file transfer occurred, that a forward was allowed or refused),
              which is stored separately from our own records because a device's self-report and our decision are
              different kinds of evidence. Command text is truncated and passed through a filter intended to
              remove credentials before it leaves the device.
            </p>

            <h3 class="text-h6 font-weight-bold mb-2">2.7 Diagnostics, Crash Reports and Logs</h3>
            <p class="text-body-1 legal-muted mb-4">
              If the agent crashes it may send us a report containing the reason, the agent version, the operating
              system, the device hostname, the process identifier and a short tail of its own log. You can also
              choose to upload agent logs when reporting a problem. Agent logs describe the software's behaviour —
              connections, errors, decisions — and are not a record of what you did inside a session.
            </p>

            <h3 class="text-h6 font-weight-bold mb-2">2.8 Notifications and Email</h3>
            <p class="text-body-1 legal-muted mb-4">
              If you enable browser push notifications, we store the subscription your browser issues so we can
              deliver them. We send service email (account verification, invitations, and security or GPU alert
              notices) through an email delivery provider.
            </p>

            <h3 class="text-h6 font-weight-bold mb-2">2.9 Diagnostics and Session Feedback</h3>
            <p class="text-body-1 legal-muted mb-4">
              The setup wizard can send <strong>anonymous setup diagnostics</strong> if you tick the box on its first
              page; it is unticked by default and not remembered for the next run. If you do, it sends one record per
              step of the install: the step's name, whether it passed, failed or was cancelled, how long it took, a
              short error code from a fixed list when it failed, the operating system family and the wizard's version
              — under a random identifier for that run. The records go to the server you enroll into: a self-hosted
              server receives its own and sends nothing to us.
            </p>
            <p class="text-body-1 legal-muted mb-4">
              After a remote-desktop session of thirty seconds or more, the viewer may ask how it went: a thumbs
              up or down and, if you like, one or more reasons from a fixed list (lag, picture, mouse or
              keyboard, couldn't connect, something else). It asks <strong>at most once a day</strong>, you can
              dismiss it, and there is no text field. A self-hosted server keeps its own ratings and sends none to us,
              and its administrator can switch the question off entirely.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">3. What We Deliberately Do Not See</h2>
            <p class="text-body-1 legal-muted mb-4">
              This is the most important section of this policy, and it is a design property of the product rather
              than a promise about our intentions.
            </p>
            <p class="text-body-1 legal-muted mb-2">
              For remote desktop, SSH and the private network, <strong>our servers coordinate connections but do not
              carry readable data</strong>. The two devices exchange the information needed to find each other, and
              then talk to each other directly. Where a direct path is impossible — a restrictive firewall, for
              example — traffic falls back to a relay, and that relay only ever moves data that is already encrypted
              end to end between your devices. Concretely, we do not receive:
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-4">
              <li class="mb-1">The contents of a remote-desktop session — the screen you view, or the keystrokes and mouse input you send</li>
              <li class="mb-1">Screen recordings — recorded directly on the device and transferred peer-to-peer when downloaded, never stored on the server</li>
              <li class="mb-1">Anything typed into, or printed by, an SSH or remote shell session</li>
              <li class="mb-1">Files transferred between your devices over remote control or the private network</li>
              <li class="mb-1">The contents of traffic routed through a tunnel, a subnet router or an exit node</li>
              <li class="mb-1">Clipboard contents synchronised during a session</li>
            </ul>
            <p class="text-body-1 legal-muted">
              We deliberately do not record session content on the server even though we operate the signalling:
              recording a terminal or screen server-side would mean shipping whatever an operator typed — passwords
              included — off the machine, which is precisely the property this design exists to avoid. What we do keep
              is the <em>metadata</em> in sections 2.5 and 2.6: that a session happened, between whom, and when.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">4. Cookies and Local Storage</h2>
            <p class="text-body-1 legal-muted mb-4">
              Your browser session is held in a <strong>cookie that JavaScript cannot read</strong> (an
              <code>HttpOnly</code> cookie), sent over HTTPS. This is deliberate: a session token readable by page
              scripts can be stolen by any cross-site scripting flaw, so we do not put one there.
            </p>
            <p class="text-body-1 legal-muted">
              Your browser's local storage holds only non-credential conveniences — a flag recording that you appear
              to be signed in, so the app knows which screen to show, and interface preferences such as table column
              choices. We also maintain a WebSocket connection for real-time device status, signalling and notifications.
              We do not use third-party tracking cookies.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">5. How We Use Your Information</h2>
            <p class="text-body-1 legal-muted mb-2">We use the information we collect to:</p>
            <ul class="text-body-1 legal-muted ml-6 mb-2">
              <li class="mb-1">Provide, maintain, and improve the MeshHarbor platform</li>
              <li class="mb-1">Authenticate your identity and manage your account</li>
              <li class="mb-1">Establish connections between your devices and route them over the private network</li>
              <li class="mb-1">Enforce the access rules you configure, and give you an audit trail of who reached what</li>
              <li class="mb-1">Deliver GPU/NPU fleet telemetry and alerts you configure</li>
              <li class="mb-1">Send service-related communications (e.g., account verification, security alerts)</li>
              <li class="mb-1">Diagnose faults, monitor performance and reliability, and detect abuse</li>
              <li class="mb-1">Comply with legal obligations</li>
            </ul>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">6. Data Sharing and Disclosure</h2>
            <p class="text-body-1 legal-muted mb-2">
              We do not sell your personal data. We may share your information only in the following circumstances:
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-2">
              <li class="mb-1"><strong>With workspace members:</strong> Your profile information is visible to members of the same workspace. Device names, their status, GPU telemetry and audit records are visible according to workspace roles and permissions.</li>
              <li class="mb-1"><strong>Between your own devices:</strong> Devices on the same private network learn each other's addresses and public keys — that is how the network functions.</li>
              <li class="mb-1"><strong>Service providers:</strong> Where configured, an email delivery provider for service email and infrastructure providers for hosting, bound by data processing agreements.</li>
              <li class="mb-1"><strong>Legal requirements:</strong> We may disclose information if required by law, regulation, legal process, or governmental request. Note that for session and network contents there is nothing for us to disclose — see section 3.</li>
              <li class="mb-1"><strong>Business transfers:</strong> In the event of a merger, acquisition, or sale of assets, your data may be transferred as part of that transaction.</li>
            </ul>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">7. Data Retention</h2>
            <p class="text-body-1 legal-muted mb-2">
              We retain your account data for as long as your account is active. Beyond that:
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-2">
              <li class="mb-1">Access and audit records — remote sessions, configuration and tunnel trails, SSH decisions and device-reported activity — are deleted automatically <strong>90 days</strong> after they are written; command execution audit records are deleted automatically after <strong>30 days</strong>, and peer-relay decision audit records after <strong>14 days</strong>.</li>
              <li class="mb-1">The record of a remote-desktop session itself — who controlled which device, when, for how long, its connection quality and the kind of network path it used — is deleted automatically <strong>25 months</strong> after the session began. Daily counts derived from these records name no one and are kept.</li>
              <li class="mb-1">Short-lived operational data such as agent diagnostic logs and raw per-minute host/GPU telemetry is deleted automatically after <strong>3 days</strong> (other short-lived connection diagnostics typically within <strong>7 days</strong>). Crash reports (2.7) are deleted automatically <strong>30 days</strong> after we receive them.</li>
              <li class="mb-1">Enrollment tokens and similar one-time credentials expire within minutes to hours. The record that an administrator issued one, and whether a device used it — never the token itself — is deleted automatically after <strong>90 days</strong>.</li>
              <li class="mb-1">Setup diagnostics sent with your consent (2.9) are deleted automatically <strong>90 days</strong> after they are written.</li>
              <li class="mb-1">A rating you give a remote-desktop session from the viewer (2.9) is kept for <strong>25 months</strong> and deleted with your account.</li>
            </ul>
            <p class="text-body-1 legal-muted">
              These deletions are enforced by the database itself rather than by a manual process. When you delete
              your account, we will remove your personal data within 30 days, except where retention is required by
              law.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">8. Data Security</h2>
            <p class="text-body-1 legal-muted">
              We implement industry-standard security measures, including encrypted connections (TLS/HTTPS),
              secure WebSocket connections, encrypted media streams, modern encryption between devices on the
              private network, signed and verified agent updates, and access controls that deny by default. Access
              to devices is gated independently at several layers, and the last of them is a setting held on the
              device itself: by default our servers cannot change it, so a compromise of our systems does not by
              itself open a device. A device's administrator may choose to delegate that setting to us, but that is
              their decision to make and it is off unless they make it. While we strive to protect your information,
              no method of electronic transmission or storage is 100% secure, and we cannot guarantee absolute
              security.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">9. Your Rights (GDPR and Global Privacy)</h2>
            <p class="text-body-1 legal-muted mb-2">
              Depending on your jurisdiction, you may have the following rights regarding your personal data:
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-2">
              <li class="mb-1"><strong>Access:</strong> Request a copy of the personal data we hold about you.</li>
              <li class="mb-1"><strong>Rectification:</strong> Request correction of inaccurate or incomplete data.</li>
              <li class="mb-1"><strong>Erasure:</strong> Request deletion of your personal data ("right to be forgotten").</li>
              <li class="mb-1"><strong>Portability:</strong> Request a machine-readable copy of your data.</li>
              <li class="mb-1"><strong>Restriction:</strong> Request that we limit how we process your data.</li>
              <li class="mb-1"><strong>Objection:</strong> Object to processing of your data for certain purposes.</li>
              <li class="mb-1"><strong>Withdraw consent:</strong> Where processing is based on consent, you may withdraw it at any time.</li>
            </ul>
            <p class="text-body-1 legal-muted">
              To exercise any of these rights, please contact us at
              <a href="mailto:privacy@meshharbor.itachi.fans" class="text-primary">privacy@meshharbor.itachi.fans</a>.
              We will respond to your request within 30 days. You also have the right to lodge a complaint with a
              supervisory authority — in Bulgaria, the Commission for Personal Data Protection.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">10. Children's Privacy</h2>
            <p class="text-body-1 legal-muted">
              MeshHarbor is not intended for use by individuals under the age of 16. We do not knowingly collect
              personal data from children. If we become aware that we have collected data from a child under 16,
              we will take steps to delete that information promptly.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">11. Changes to This Policy</h2>
            <p class="text-body-1 legal-muted">
              We may update this Privacy Policy from time to time. We will notify you of material changes by
              posting the updated policy on this page and updating the "Last updated" date. Your continued use
              of MeshHarbor after any changes constitutes acceptance of the updated policy.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">12. Contact Us</h2>
            <p class="text-body-1 legal-muted">
              If you have any questions or concerns about this Privacy Policy or our data practices, please
              contact us at:
            </p>
            <p class="text-body-1 legal-muted mt-2">
              <strong>Email:</strong> <a href="mailto:privacy@meshharbor.itachi.fans" class="text-primary">privacy@meshharbor.itachi.fans</a>
            </p>
            <p class="text-body-1 legal-muted mt-2">
              The data controller is <strong>G ROX EOOD</strong>, registered in the Bulgarian Commercial Register
              under UIC 205174895, with its registered office at Plovdivska 110, 4400 Pazardzhik, Bulgaria, and
              represented by Goran Jovanov, Manager. Full company details are set out in our
              <router-link to="/imprint" class="text-primary">Imprint</router-link>.
            </p>
          </section>
        </template>
      </v-container>
    </div>
  </v-theme-provider>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'

const { t, locale } = useI18n()
const isZh = computed(() => String(locale.value).toLowerCase().startsWith('zh'))
</script>

<style scoped>
.legal-page {
  background: #ffffff;
  color: #1a1a2e;
  min-height: 100vh;
}

.legal-container {
  max-width: 800px;
}

.legal-muted {
  color: rgba(26, 26, 46, 0.75) !important;
  line-height: 1.7;
}

code {
  background: rgba(26, 26, 46, 0.06);
  padding: 1px 5px;
  border-radius: 3px;
  font-size: 0.9em;
}
</style>
