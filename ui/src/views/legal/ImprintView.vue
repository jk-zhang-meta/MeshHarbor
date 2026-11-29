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

        <h1 class="text-h4 text-md-h3 font-weight-bold mb-2">{{ t('mh.legal.imprintTitle') }}</h1>
        <p class="text-body-2 legal-muted mb-8">{{ t('mh.legal.lastUpdatedAug2026') }}</p>

        <template v-if="isZh">
          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">1. 运营主体</h2>
            <p class="text-body-1 legal-muted">
              MeshHarbor 由 <strong>G ROX EOOD</strong> 运营，该公司是在保加利亚商业登记处注册的一人有限责任公司（ЕООД）。
            </p>
            <p class="text-body-1 legal-muted mt-2">
              该公司在登记簿中的西里尔字母注册名称为 <strong>„Г РОКС" ЕООД</strong>，其登记的拉丁字母拼写为 <strong>G ROX</strong>。“G ROX EOOD”即该同一法律实体的拉丁字母名称形式。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">2. 注册地址</h2>
            <p class="text-body-1 legal-muted">
              Plovdivska 110<br>
              4400 Pazardzhik<br>
              Bulgaria（保加利亚）
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">3. 商业登记与增值税号</h2>
            <p class="text-body-1 legal-muted">
              <strong>统一识别码（UIC/EIK）：</strong>205174895<br>
              <strong>登记机关：</strong>保加利亚共和国登记署商业登记处与非营利法人登记处<br>
              <strong>增值税识别号（VAT）：</strong>BG205174895
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">4. 法定代表人</h2>
            <p class="text-body-1 legal-muted">
              <strong>Goran Jovanov</strong>——经理兼公司全部股本的唯一所有者，有权代表 G ROX EOOD 并使其承担法律约束力。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">5. 联系方式</h2>
            <p class="text-body-1 legal-muted">
              <strong>电子邮箱：</strong><a href="mailto:legal@meshharbor.itachi.fans" class="text-primary">legal@meshharbor.itachi.fans</a><br>
              <strong>隐私与数据保护：</strong><a href="mailto:privacy@meshharbor.itachi.fans" class="text-primary">privacy@meshharbor.itachi.fans</a><br>
              <strong>电话：</strong><a href="tel:+359877118883" class="text-primary">+359 87 711 8883</a>
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">6. G ROX EOOD 运营的网站</h2>
            <p class="text-body-1 legal-muted">
              <a href="https://meshharbor.itachi.fans" class="text-primary">meshharbor.itachi.fans</a> 由 G ROX EOOD 拥有并运营，该域名下的相关电子邮箱均归属于本公司。
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">7. 内容责任</h2>
            <p class="text-body-1 legal-muted">
              G ROX EOOD 对其在本网站发布的内容负责；平台用户创建和分享的内容由相应用户自行承担责任，详见我们的<router-link to="/terms" class="text-primary">服务条款</router-link>。关于我们如何处理个人数据，请参阅<router-link to="/privacy" class="text-primary">隐私政策</router-link>。
            </p>
          </section>

          <!--
            Deliberately no EU "Online Dispute Resolution platform" link here.
            Regulation (EU) 2024/3228 repealed Regulation (EU) No 524/2013 and
            the ODR platform ceased operating on 20 July 2025, so the link that
            still appears in most imprint boilerplate is dead. Do not re-add it.
          -->
          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">8. 消费者争议解决</h2>
            <p class="text-body-1 legal-muted">
              我们既无义务也不参与消费者仲裁机构前的争议解决程序。我们更愿意直接与您沟通解决任何问题——请致信 <a href="mailto:legal@meshharbor.itachi.fans" class="text-primary">legal@meshharbor.itachi.fans</a>，我们将尽快回复。
            </p>
          </section>
        </template>

        <template v-else>
          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">1. Operator</h2>
            <p class="text-body-1 legal-muted">
              MeshHarbor is operated by <strong>G ROX EOOD</strong>, a single-member limited liability company
              (ЕООД) registered in the Bulgarian Commercial Register.
            </p>
            <p class="text-body-1 legal-muted mt-2">
              The company is recorded in the register in Cyrillic as <strong>„Г РОКС" ЕООД</strong>, with
              <strong>G ROX</strong> entered as its registered Latin spelling. "G ROX EOOD" is the Latin form of
              that same legal entity.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">2. Registered Office</h2>
            <p class="text-body-1 legal-muted">
              Plovdivska 110<br>
              4400 Pazardzhik<br>
              Bulgaria
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">3. Registration and VAT</h2>
            <p class="text-body-1 legal-muted">
              <strong>Unified Identification Code (UIC/EIK):</strong> 205174895<br>
              <strong>Register:</strong> Commercial Register and Register of Non-Profit Legal Entities,
              Registry Agency of the Republic of Bulgaria<br>
              <strong>VAT identification number:</strong> BG205174895
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">4. Represented By</h2>
            <p class="text-body-1 legal-muted">
              <strong>Goran Jovanov</strong> — Manager, and sole owner of the company's capital. He is authorised
              to represent and bind G ROX EOOD.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">5. Contact</h2>
            <p class="text-body-1 legal-muted">
              <strong>Email:</strong> <a href="mailto:legal@meshharbor.itachi.fans" class="text-primary">legal@meshharbor.itachi.fans</a><br>
              <strong>Privacy and data protection:</strong>
              <a href="mailto:privacy@meshharbor.itachi.fans" class="text-primary">privacy@meshharbor.itachi.fans</a><br>
              <strong>Telephone:</strong> <a href="tel:+359877118883" class="text-primary">+359 87 711 8883</a>
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">6. Websites Operated by G ROX EOOD</h2>
            <p class="text-body-1 legal-muted">
              <a href="https://meshharbor.itachi.fans" class="text-primary">meshharbor.itachi.fans</a> and
              <a href="https://meshharbor.itachi.fans" class="text-primary">meshharbor.itachi.fans</a> are both owned and operated by
              G ROX EOOD, and email addresses on either domain belong to the company.
            </p>
          </section>

          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">7. Responsibility for Content</h2>
            <p class="text-body-1 legal-muted">
              G ROX EOOD is responsible for the content it publishes on these websites. Content created and
              shared by users of the platform remains the responsibility of those users, as set out in our
              <router-link to="/terms" class="text-primary">Terms of Service</router-link>. How we handle
              personal data is described in our
              <router-link to="/privacy" class="text-primary">Privacy Policy</router-link>.
            </p>
          </section>

          <!--
            Deliberately no EU "Online Dispute Resolution platform" link here.
            Regulation (EU) 2024/3228 repealed Regulation (EU) No 524/2013 and
            the ODR platform ceased operating on 20 July 2025, so the link that
            still appears in most imprint boilerplate is dead. Do not re-add it.
          -->
          <section class="mb-8">
            <h2 class="text-h5 font-weight-bold mb-3">8. Consumer Disputes</h2>
            <p class="text-body-1 legal-muted">
              We are neither obliged nor willing to participate in dispute resolution proceedings before a
              consumer arbitration board. We would much rather resolve any concern directly — please write to
              <a href="mailto:legal@meshharbor.itachi.fans" class="text-primary">legal@meshharbor.itachi.fans</a> and we will respond.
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
