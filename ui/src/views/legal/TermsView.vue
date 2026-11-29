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

        <h1 class="text-h4 text-md-h3 font-weight-bold mb-2">{{ t('mh.legal.termsTitle') }}</h1>
        <p class="text-body-2 legal-muted mb-8">{{ t('mh.legal.lastUpdatedNov2026') }}</p>

        <template v-if="isZh">
          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">1. 引言与接受</h2>
            <p class="text-body-1 legal-muted mb-4">
              本服务条款（“本条款”）规范您对 MeshHarbor（“MeshHarbor”、“我们”）的访问与使用；本平台位于 <a href="https://meshharbor.itachi.fans" class="text-primary">meshharbor.itachi.fans</a>，由 G ROX EOOD 运营（详见我们的<router-link to="/imprint" class="text-primary">法律声明与主体信息</router-link>）。
            </p>
            <p class="text-body-1 legal-muted mb-2">
              MeshHarbor 为您已注册的设备提供统一平台：
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-4">
              <li class="mb-1"><strong>远程桌面</strong>——通过浏览器查看和控制已注册设备的屏幕、键盘、鼠标、剪贴板，并进行点对点文件传输与设备端录屏。</li>
              <li class="mb-1"><strong>私有组网</strong>——在您的设备之间构建加密 Mesh 私有网络，支持子网路由器、出口节点、隧道、SOCKS5 代理及 SSH 访问。</li>
              <li class="mb-1"><strong>设备集群与 GPU/NPU 运维</strong>——设备注册、更新、远程配置、访问控制、审计追踪以及 GPU/NPU 遥测与告警。</li>
            </ul>
            <p class="text-body-1 legal-muted">
              使用上述功能需要在相关设备上安装我们的 Agent 软件。第 4 至第 6 节规定了与这些功能相关的核心义务，因为它们涉及对真实计算机与真实网络的访问，请务必仔细阅读。创建账户或使用 MeshHarbor 即表示您同意受本条款约束；若您不同意，请勿使用本平台。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">2. 使用资格</h2>
            <p class="text-body-1 legal-muted">
              您必须年满 16 周岁方可使用 MeshHarbor。使用本平台即表示您声明并保证符合该年龄要求且具备订立本条款的法律行为能力。如您代表某一组织使用 MeshHarbor，即表示您有权代表该组织受本条款约束。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">3. 账户责任</h2>
            <p class="text-body-1 legal-muted mb-2">
              在 MeshHarbor 创建账户时，您同意：
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-2">
              <li class="mb-1">提供准确、完整的注册信息</li>
              <li class="mb-1">妥善保管登录凭据的安全与机密性</li>
              <li class="mb-1">如发现任何未经授权使用您账户的情况，立即通知我们</li>
              <li class="mb-1">对您账户下发生的一切活动承担责任</li>
            </ul>
            <p class="text-body-1 legal-muted">
              您可通过邮箱与密码或已配置的第三方登录提供商进行身份验证，并自行负责维护所选认证方式的安全性。由于您的账户可用于访问已注册设备，强烈建议采取充分的安全防护措施。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">4. Agent 与已注册设备</h2>
            <p class="text-body-1 legal-muted mb-4">
              远程桌面和私有组网通过在您注册的每台设备上运行我们的 Agent 软件（“Agent”）实现。您需使用工作空间签发的注册令牌自行完成安装。
            </p>
            <p class="text-body-1 legal-muted mb-2">注册设备即表示您声明并同意：</p>
            <ul class="text-body-1 legal-muted ml-6 mb-4">
              <li class="mb-1"><strong>您拥有合法安装授权。</strong>该设备归您所有，或您已获得设备所有者及管理员的明确许可。未经授权在雇主、学校、客户或他人设备上安装 Agent 违反本条款，并可能构成违法行为。</li>
              <li class="mb-1"><strong>Agent 以管理员权限运行。</strong>在 Windows 上通常以系统服务运行，在 Linux 与 macOS 上通常以 root 运行，这是采集屏幕、注入键鼠输入及管理网络栈所必需的。Agent 执行的命令与会话会继承相应权限。</li>
              <li class="mb-1"><strong>每台主机运行一个 Agent。</strong>Agent 按单机单守护进程设计，可能会调整虚拟网卡、路由、DNS 和防火墙规则等宿主机网络配置以提供组网能力。</li>
              <li class="mb-1"><strong>自动更新机制。</strong>Agent 可能会自动下载并安装经签名的更新，以便在无需手动干预的情况下及时修复安全问题。</li>
              <li class="mb-1"><strong>您始终对该设备负责。</strong>包括您授权访问该设备的任何人员通过该设备执行的一切操作。</li>
            </ul>
            <p class="text-body-1 legal-muted">
              您可随时在工作空间中移除设备，并在设备本地卸载 Agent。在工作空间中移除设备会撤销其网络访问权限，但不会自动卸载设备上的软件。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">5. 远程访问与控制</h2>
            <p class="text-body-1 legal-muted mb-4">
              远程桌面允许经授权的用户查看并控制已注册设备的屏幕、键盘、鼠标、剪贴板以及（启用时的）文件传输；相关功能还支持在设备上执行命令及建立 SSH 会话。
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-4">
              <li class="mb-1"><strong>仅连接您有权使用的设备。</strong>工作空间角色与设备本地设置决定您被允许的操作，但二者均不能替代设备实际使用者的许可。</li>
              <li class="mb-1"><strong>无人值守访问属于自主配置选择。</strong>设备可配置为无需现场人员确认即可接受会话。采取此配置者有责任告知设备使用者并履行适用的告知义务——许多国家与地区的职场及隐私法律要求在监控或远程访问前进行通知。</li>
              <li class="mb-1"><strong>仅记录会话事件，不记录会话内容。</strong>我们记录谁在何时连接了哪台设备，但有意不录制屏幕画面、键盘敲击或命令输出——详见<router-link to="/privacy" class="text-primary">隐私政策</router-link>。</li>
              <li class="mb-1"><strong>命令与终端默认以 Agent 权限运行</strong>，除非设备配置为降权至指定账户。请视同对该机器的物理接触来谨慎使用此权限。</li>
              <li class="mb-1"><strong>您对会话中的行为负责。</strong>即使具备技术能力，未经许可读取他人文件、截取屏幕或冒充他人操作仍可能违法。</li>
            </ul>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">6. 私有网络、隧道与出口节点</h2>
            <p class="text-body-1 legal-muted mb-4">
              MeshHarbor 可将您的设备接入加密私有网络并在设备间路由流量。部分功能会让他人流量经由您的网络基础设施，或让您的流量经由他人的基础设施，因此附带相应义务。
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-4">
              <li class="mb-1"><strong>子网路由器</strong>会将整个局域网暴露给 Mesh 网络。请仅广播您有权开放的网段。</li>
              <li class="mb-1"><strong>出口节点</strong>会将一台设备的全部互联网流量经由另一节点转发。若您运营出口节点，他人流量在外部看来将源自您的线路与 IP；若您使用出口节点，您的流量在外部看来将源自对方线路。双向均须获得相关线路责任方的同意，并注意不要违反运营商或企业网络的可接受使用政策。</li>
              <li class="mb-1"><strong>隧道、端口转发与 SOCKS5 代理</strong>可访问已注册设备本机或经其可达的服务。请勿利用它们绕过未经授权的网络管控，或暴露您无权公开的服务。</li>
              <li class="mb-1"><strong>访问控制由您自行配置。</strong>访问规则默认拒绝未明确放行的流量；放宽规则由您自主决定并承担责任。</li>
            </ul>
            <p class="text-body-1 legal-muted">
              您不得利用私有网络掩盖非法活动、规避合法限制，或对您不拥有且未获授权测试的系统实施攻击、扫描或干扰。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">7. 可接受使用规范</h2>
            <p class="text-body-1 legal-muted mb-2">
              您同意不会利用 MeshHarbor 从事以下行为：
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-2">
              <li class="mb-1">未经设备所有者及使用者授权访问、控制或监控任何设备</li>
              <li class="mb-1">在您无权安装软件的设备上安装 Agent</li>
              <li class="mb-1">以绕过您无权规避的网络限制为目的路由、隧道转发或代理流量</li>
              <li class="mb-1">对您不拥有且未获书面测试许可的系统进行扫描、探测、攻击或干扰</li>
              <li class="mb-1">将本平台用作非法活动的匿名化基础设施</li>
              <li class="mb-1">传播恶意软件或滥用已注册设备及网络中继</li>
              <li class="mb-1">冒充任何个人或实体，或虚假陈述您的身份</li>
              <li class="mb-1">试图未经授权访问其他用户的账户、工作空间、设备或数据</li>
              <li class="mb-1">干扰或破坏 MeshHarbor 平台、服务器、中继或相连网络</li>
              <li class="mb-1">利用本平台违反任何适用法律法规，包括出口管制与制裁法</li>
              <li class="mb-1">未经授权及未取得法定同意即录制或截取远程设备屏幕</li>
              <li class="mb-1">未经我们事先书面同意，使用自动化机器人或脚本访问本平台</li>
            </ul>
            <p class="text-body-1 legal-muted">
              我们保留对任何违规行为进行调查并采取适当措施的权利，包括暂停或终止您的账户，或将相关设备从网络中断开。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">8. 知识产权</h2>
            <p class="text-body-1 legal-muted">
              MeshHarbor 平台（包括软件、Agent、设计、标识、商标与文档）归 <strong>G ROX EOOD</strong> 所有并受知识产权法保护。未经我们事先书面许可，本条款不授予您使用我们商标、标识或品牌资产的任何权利；凡未明确授予的权利均予以保留。开源组件继续受其各自适用的开源许可证约束（服务端为 AGPL-3.0，Agent 为 MPL-2.0，以及相关第三方许可证）。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">9. 屏幕录制同意</h2>
            <p class="text-body-1 legal-muted mb-4">
              MeshHarbor 在远程桌面会话中提供可选的设备端录屏功能。使用该功能即表示您知悉并同意：
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-2">
              <li class="mb-1">远程录屏同时需要设备本地许可与相应的工作空间权限</li>
              <li class="mb-1">录制进行期间，设备屏幕会显示醒目提示，设备前的任何人均可随时立即停止录制</li>
              <li class="mb-1">录像文件保存在设备本地，下载时采用点对点传输，绝不存储在我们的服务器上</li>
              <li class="mb-1">您有责任遵守所在司法管辖区关于录屏告知与同意的一切适用法律</li>
            </ul>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">10. 终止服务</h2>
            <p class="text-body-1 legal-muted mb-4">
              您可随时联系我们或通过账户设置注销您的账户。若您违反本条款、从事禁止行为或因法律要求，我们可能会暂停或终止您的账户。
            </p>
            <p class="text-body-1 legal-muted">
              账户终止后，您使用本平台的权利立即终止，已注册设备将失去对私有网络的访问权限。我们可能按法律要求保留部分数据。从您的设备上卸载 Agent 仍由您自行负责。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">11. 免责声明</h2>
            <p class="text-body-1 legal-muted">
              MeshHarbor 按“现状（AS IS）”和“可用（AS AVAILABLE）”基础提供，不附带任何明示或默示保证，包括但不限于适销性、特定用途适用性及不侵权保证。我们不保证平台永不中断、完全无错或绝对安全。远程桌面响应速度与网络吞吐等实时性能取决于设备间的网络状况（超出我们的控制范围），且 MeshHarbor 不能替代对设备的物理访问或您自己的数据备份。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">12. 责任限制</h2>
            <p class="text-body-1 legal-muted">
              在适用法律允许的最大范围内，G ROX EOOD 及其高管、董事、员工和代理人对因您使用本平台而产生或与之相关的任何间接、附带、特殊、后果性或惩罚性损害（包括但不限于数据丢失、利润损失或业务中断）概不承担责任。本条款中的任何内容均不排除依法不得排除的责任，包括因过失造成的人身伤亡、欺诈或强制性消费者保护法项下的责任。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">13. 赔偿</h2>
            <p class="text-body-1 legal-muted">
              您同意就因您使用本平台、您注册的设备、您经由私有网络路由的流量、您违反本条款或侵犯第三方权利而引起的任何索赔、责任、损害、损失和费用（含合理律师费），为 G ROX EOOD 提供赔偿、抗辩并使其免受损害。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">14. 适用法律与争议解决</h2>
            <p class="text-body-1 legal-muted">
              本条款受 G ROX EOOD 注册地<strong>保加利亚共和国</strong>法律管辖（不适用法律冲突规则）。如发生争议，双方应首先尝试友好协商，请致信 <a href="mailto:legal@meshharbor.itachi.fans" class="text-primary">legal@meshharbor.itachi.fans</a>。协商不成的，提交保加利亚有管辖权的法院解决。如果您是欧盟境内的消费者居民，本条款不剥夺您居住国强制性法律赋予您的保护，也不影响您在该国提起诉讼的权利。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">15. 条款变更</h2>
            <p class="text-body-1 legal-muted">
              我们可能会不时更新本服务条款。重大变更将通过在本页面发布新条款并更新“最后更新”日期的方式告知，重要变动也可能通过电子邮件或站内通知提醒。变更生效后您继续使用 MeshHarbor，即视为您同意接受修订后的条款。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">16. 可分割性</h2>
            <p class="text-body-1 legal-muted">
              若本条款中任何条文被认定为不可执行或无效，该条文应在必要的最小范围内受限或删除，其余条款仍保持完全效力。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">17. 联系我们</h2>
            <p class="text-body-1 legal-muted">
              如您对本服务条款有任何疑问或意见，请通过以下方式联系我们：
            </p>
            <p class="text-body-1 legal-muted mt-2">
              <strong>电子邮箱：</strong> <a href="mailto:legal@meshharbor.itachi.fans" class="text-primary">legal@meshharbor.itachi.fans</a>
            </p>
            <p class="text-body-1 legal-muted mt-2">
              MeshHarbor 由 <strong>G ROX EOOD</strong> 运营，注册于保加利亚商业登记处（UIC 205174895），注册地址为 Plovdivska 110, 4400 Pazardzhik, Bulgaria，法定代表人为经理 Goran Jovanov。完整公司信息请见<router-link to="/imprint" class="text-primary">法律声明与主体信息</router-link>。
            </p>
          </section>
        </template>

        <template v-else>
          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">1. Introduction and Acceptance</h2>
            <p class="text-body-1 legal-muted mb-4">
              These Terms of Service ("Terms") govern your access to and use of MeshHarbor ("MeshHarbor," "we," "us,"
              or "our"), available at <a href="https://meshharbor.itachi.fans" class="text-primary">meshharbor.itachi.fans</a> and
              operated by G ROX EOOD (see our <router-link to="/imprint" class="text-primary">Imprint</router-link>).
            </p>
            <p class="text-body-1 legal-muted mb-2">
              MeshHarbor provides a unified platform for your enrolled devices:
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-4">
              <li class="mb-1"><strong>Remote desktop</strong> — viewing and controlling the screen, keyboard, mouse, clipboard, P2P file transfer and device-side screen recording of enrolled devices from your browser.</li>
              <li class="mb-1"><strong>Private networking</strong> — an encrypted mesh network between your devices, with subnet routers, exit nodes, tunnels, a SOCKS5 proxy and SSH access.</li>
              <li class="mb-1"><strong>Fleet &amp; GPU/NPU operations</strong> — device enrollment, updates, remote configuration, access control, audit trails, and GPU/NPU telemetry and alerts.</li>
            </ul>
            <p class="text-body-1 legal-muted">
              Using these capabilities requires installing our agent software on the devices concerned. Sections 4 to 6
              set out obligations specific to those features; they matter more than the rest of this document,
              because they concern access to real machines and real networks. By creating an account or using
              MeshHarbor, you agree to be bound by these Terms. If you do not agree, please do not use the platform.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">2. Eligibility</h2>
            <p class="text-body-1 legal-muted">
              You must be at least 16 years of age to use MeshHarbor. By using the platform, you represent and warrant
              that you meet this age requirement and have the legal capacity to enter into these Terms. If you are
              using MeshHarbor on behalf of an organization, you represent that you have the authority to bind that
              organization to these Terms.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">3. Account Responsibilities</h2>
            <p class="text-body-1 legal-muted mb-2">
              When you create an account on MeshHarbor, you agree to:
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-2">
              <li class="mb-1">Provide accurate and complete registration information</li>
              <li class="mb-1">Maintain the security and confidentiality of your login credentials</li>
              <li class="mb-1">Promptly notify us of any unauthorized use of your account</li>
              <li class="mb-1">Accept responsibility for all activities that occur under your account</li>
            </ul>
            <p class="text-body-1 legal-muted">
              You may authenticate using email and password, or through a configured third-party sign-in provider.
              You are responsible for maintaining the security of your chosen authentication method. Because your
              account can be used to reach enrolled devices, we strongly recommend protecting it accordingly.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">4. The Agent and Enrolled Devices</h2>
            <p class="text-body-1 legal-muted mb-4">
              Remote desktop and private networking work by running our agent software (the "agent") on each
              device you enroll. You install it yourself, using an enrollment token issued from your workspace.
            </p>
            <p class="text-body-1 legal-muted mb-2">By enrolling a device, you represent and agree that:</p>
            <ul class="text-body-1 legal-muted ml-6 mb-4">
              <li class="mb-1"><strong>You are authorised to install it.</strong> The device is yours, or you have permission from its owner and from whoever administers it. Installing the agent on a device belonging to an employer, a school, a client or anyone else without their authorisation is a violation of these Terms, and may also be unlawful.</li>
              <li class="mb-1"><strong>The agent runs with administrative privilege.</strong> On Windows it typically runs as a system service; on Linux and macOS it typically runs as root. This is required to capture the screen, inject input and manage the network stack. Commands and sessions the agent carries out inherit that privilege.</li>
              <li class="mb-1"><strong>One agent per machine.</strong> The agent is designed as a single daemon per device and may adjust host-level network settings, including virtual network adapters, routes, DNS and firewall rules, to provide the mesh.</li>
              <li class="mb-1"><strong>It updates itself.</strong> The agent may download and install signed updates so that security fixes reach devices without manual intervention.</li>
              <li class="mb-1"><strong>You remain responsible for the device.</strong> Including for anything done through it by anyone you grant access to.</li>
            </ul>
            <p class="text-body-1 legal-muted">
              You may remove a device from your workspace at any time, and uninstall the agent from the device
              itself. Removing a device from the workspace revokes its access to the network; it does not by
              itself uninstall the software.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">5. Remote Access and Control</h2>
            <p class="text-body-1 legal-muted mb-4">
              Remote desktop lets an authorised user see and control an enrolled device: its screen, keyboard,
              mouse, clipboard and — where enabled — file transfer. Related features allow running commands on a
              device and opening SSH sessions to it.
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-4">
              <li class="mb-1"><strong>Only connect to devices you are entitled to use.</strong> Your workspace role and the device's own settings determine what you may do; neither replaces the permission of the people who use that device.</li>
              <li class="mb-1"><strong>Unattended access is a deliberate choice.</strong> A device may be configured to accept sessions without someone present to approve them. Whoever configures it that way is responsible for telling the device's users, and for any legal obligation to inform them — workplace and privacy law in many countries requires notice before monitoring or remote access.</li>
              <li class="mb-1"><strong>Sessions are recorded as events, not as content.</strong> We log who connected, to what, and when. We deliberately do not record screen contents, keystrokes or command output — see our <router-link to="/privacy" class="text-primary">Privacy Policy</router-link>.</li>
              <li class="mb-1"><strong>Commands and shells run with the agent's privilege</strong> unless the device is configured to drop to a specific account. Treat that access as you would physical access to the machine.</li>
              <li class="mb-1"><strong>You are responsible for what you do in a session.</strong> Reading someone's files, capturing their screen or acting as them may be unlawful even where you hold the technical ability to do it.</li>
            </ul>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">6. The Private Network, Tunnels and Exit Nodes</h2>
            <p class="text-body-1 legal-muted mb-4">
              MeshHarbor can join your devices into an encrypted private network and route traffic between them. Some
              of these features move other people's traffic through your infrastructure, or yours through theirs,
              and carry obligations accordingly.
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-4">
              <li class="mb-1"><strong>Subnet routers</strong> expose a whole local network to the mesh. Only advertise networks you are entitled to expose.</li>
              <li class="mb-1"><strong>Exit nodes</strong> send a device's entire internet traffic out through another node. If you operate an exit node, traffic from other users will appear to originate from your connection and your IP address; if you use one, your traffic appears to come from someone else's. Both directions require the consent of whoever is responsible for the connection involved, and may breach the acceptable-use policy of an internet or corporate network provider.</li>
              <li class="mb-1"><strong>Tunnels, port forwarding and the SOCKS5 proxy</strong> reach services on or through an enrolled device. Do not use them to bypass a network control you are not authorised to bypass, or to expose a service you do not have the right to expose.</li>
              <li class="mb-1"><strong>Access control is yours to set.</strong> Access rules default to denying what has not been granted. Widening them is your decision and your responsibility.</li>
            </ul>
            <p class="text-body-1 legal-muted">
              You must not use the private network to conceal unlawful activity, to evade a lawful restriction, or
              to attack, scan or interfere with systems you do not own or have permission to test.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">7. Acceptable Use</h2>
            <p class="text-body-1 legal-muted mb-2">
              You agree not to use MeshHarbor to:
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-2">
              <li class="mb-1">Access, control or monitor any device without the authorisation of its owner and users</li>
              <li class="mb-1">Install the agent on a device you are not entitled to install software on</li>
              <li class="mb-1">Route, tunnel or proxy traffic in a way that evades a network restriction you are not authorised to evade</li>
              <li class="mb-1">Scan, probe, attack or interfere with systems you do not own or have written permission to test</li>
              <li class="mb-1">Operate the platform as anonymising infrastructure for unlawful activity</li>
              <li class="mb-1">Distribute malware or abuse enrolled devices or network relays</li>
              <li class="mb-1">Impersonate any person or entity, or misrepresent your identity</li>
              <li class="mb-1">Attempt to gain unauthorized access to other users' accounts, workspaces, devices or data</li>
              <li class="mb-1">Interfere with or disrupt the platform, servers, relays, or networks connected to MeshHarbor</li>
              <li class="mb-1">Use the platform to violate any applicable law or regulation, including export control and sanctions law</li>
              <li class="mb-1">Record or capture a remote device's screen without authorization and any consent required by law</li>
              <li class="mb-1">Use automated bots or scripts to access the platform without our prior written consent</li>
            </ul>
            <p class="text-body-1 legal-muted">
              We reserve the right to investigate and take appropriate action against any violations, including
              suspending or terminating your account or disconnecting a device from the network.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">8. Intellectual Property</h2>
            <p class="text-body-1 legal-muted">
              The MeshHarbor platform, including its software, agent, design, logos, trademarks, and documentation, is
              owned by <strong>G ROX EOOD</strong> and is protected by intellectual property laws. These Terms do not
              grant you any right to use our trademarks, logos, or brand assets without our prior written permission.
              All rights not expressly granted to you are reserved. Open-source components remain governed by their
              applicable licences (AGPL-3.0 for the server, MPL-2.0 for the agent, and third-party licences).
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">9. Screen Recording Consent</h2>
            <p class="text-body-1 legal-muted mb-4">
              MeshHarbor offers optional device-side screen recording during remote-desktop sessions. By using this
              feature, you acknowledge and agree that:
            </p>
            <ul class="text-body-1 legal-muted ml-6 mb-2">
              <li class="mb-1">Remote screen recording requires both device-local approval and the appropriate workspace permission</li>
              <li class="mb-1">The device displays a visible indicator while recording is active, and anyone at the device can stop it immediately</li>
              <li class="mb-1">Recordings are stored locally on the device and transferred peer-to-peer on download — never stored on our servers</li>
              <li class="mb-1">You are responsible for complying with all applicable laws regarding recording consent in your jurisdiction</li>
            </ul>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">10. Termination</h2>
            <p class="text-body-1 legal-muted mb-4">
              You may terminate your account at any time by contacting us or through your account settings.
              We may suspend or terminate your account if you violate these Terms, engage in prohibited conduct,
              or if required by law.
            </p>
            <p class="text-body-1 legal-muted">
              Upon termination, your right to use the platform ceases immediately and enrolled devices lose access
              to the private network. We may retain certain data as required by law. Uninstalling the agent from your
              devices remains your responsibility.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">11. Disclaimers</h2>
            <p class="text-body-1 legal-muted">
              MeshHarbor is provided on an "AS IS" and "AS AVAILABLE" basis without warranties of any kind, whether
              express or implied, including but not limited to warranties of merchantability, fitness for a
              particular purpose, and non-infringement. We do not warrant that the platform will be uninterrupted,
              error-free, or secure. Real-time performance — remote-desktop responsiveness and network throughput —
              depends on network conditions between the devices involved, which are outside our control, and MeshHarbor
              is not a substitute for physical access to a device or for your own backups.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">12. Limitation of Liability</h2>
            <p class="text-body-1 legal-muted">
              To the maximum extent permitted by applicable law, G ROX EOOD and its officers, directors,
              employees, and agents shall not be liable for any indirect, incidental, special, consequential, or
              punitive damages, including but not limited to loss of data, loss of profits, or business
              interruption, arising out of or in connection with your use of the platform. Nothing in these Terms
              excludes liability that cannot lawfully be excluded, including for death or personal injury caused by
              negligence, for fraud, or under mandatory consumer protection law.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">13. Indemnification</h2>
            <p class="text-body-1 legal-muted">
              You agree to indemnify, defend, and hold harmless G ROX EOOD from and against any
              claims, liabilities, damages, losses, and expenses (including reasonable legal fees) arising from
              your use of the platform, devices you enroll, traffic you route through the private network, your
              violation of these Terms, or your violation of any rights of a third party.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">14. Governing Law and Disputes</h2>
            <p class="text-body-1 legal-muted">
              These Terms are governed by the laws of the <strong>Republic of Bulgaria</strong>, where G ROX EOOD is
              established, without regard to conflict of law principles. Any dispute shall first be attempted to be
              resolved through good-faith negotiation; please write to
              <a href="mailto:legal@meshharbor.itachi.fans" class="text-primary">legal@meshharbor.itachi.fans</a>. Failing that, disputes
              shall be subject to the courts of competent jurisdiction in Bulgaria. If you are a consumer resident
              in the EU, this does not deprive you of the protection of mandatory provisions of the law of your
              country of residence, or of your right to bring proceedings there.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">15. Changes to These Terms</h2>
            <p class="text-body-1 legal-muted">
              We may update these Terms from time to time. We will notify you of material changes by posting
              the updated Terms on this page and updating the "Last updated" date. For significant changes, we
              may also notify you via email or an in-app notification. Your continued use of MeshHarbor after the
              effective date of any changes constitutes acceptance of the updated Terms.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">16. Severability</h2>
            <p class="text-body-1 legal-muted">
              If any provision of these Terms is found to be unenforceable or invalid, that provision shall be
              limited or eliminated to the minimum extent necessary, and the remaining provisions shall continue
              in full force and effect.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">17. Contact Us</h2>
            <p class="text-body-1 legal-muted">
              If you have any questions or concerns about these Terms of Service, please contact us at:
            </p>
            <p class="text-body-1 legal-muted mt-2">
              <strong>Email:</strong> <a href="mailto:legal@meshharbor.itachi.fans" class="text-primary">legal@meshharbor.itachi.fans</a>
            </p>
            <p class="text-body-1 legal-muted mt-2">
              MeshHarbor is operated by <strong>G ROX EOOD</strong>, registered in the Bulgarian Commercial Register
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
</style>
