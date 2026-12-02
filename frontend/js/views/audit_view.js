export const auditView = `
<section class="view" v-if="tab===7">
  <header class="view-head"><h2>操作审计</h2><p class="muted">动作留痕、鉴权裁决与字段变更；只读拒写/争用败阵在此显红或显黄</p></header>
  <div class="panel">
    <h3>鉴权闸痕迹 · 鉴权驳回 / 只读写证互斥争用</h3>
    <table class="data-table">
      <thead><tr><th>动作</th><th>裁决</th><th>目标键/证号</th><th>主体</th><th>角色核对依据</th><th>时刻</th></tr></thead>
      <tbody>
        <tr v-for="t in authzTraces" :key="'az-'+t.id">
          <td>{{ t.action }}</td>
          <td><span class="pill" :class="t.tone || 'bad'">{{ t.verdict_label || t.verdict }}</span></td>
          <td>{{ t.target }}</td>
          <td>{{ t.actor }}<span v-if="t.actor_role" class="muted">（{{ t.actor_role }}）</span></td>
          <td class="muted">{{ t.detail_json }}</td>
          <td class="muted">{{ t.created_at }}</td>
        </tr>
        <tr v-if="!authzTraces.length"><td colspan="6" class="muted">暂无鉴权驳回或争用痕迹（只读令牌尝试写正式证、两路抢「只读写证互斥」时会出现在这里）</td></tr>
      </tbody>
    </table>
  </div>
  <div class="grid-2">
    <div class="panel">
      <h3>审计日志（含服务端鉴权裁决）</h3>
      <table class="data-table">
        <thead><tr><th>动作</th><th>裁决</th><th>目标</th><th>操作者</th><th>时刻</th></tr></thead>
        <tbody>
          <tr v-for="a in audits" :key="a.id">
            <td>{{ a.action }}</td>
            <td><span class="pill" :class="a.tone || 'ok'">{{ a.verdict_label || '正常' }}</span></td>
            <td>{{ a.target }}</td>
            <td>{{ a.actor }}<span v-if="a.actor_role" class="muted">（{{ a.actor_role }}）</span></td>
            <td class="muted">{{ a.created_at }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <div class="panel">
      <h3>变更历史</h3>
      <table class="data-table">
        <thead><tr><th>表</th><th>字段</th><th>旧→新</th><th>操作者</th></tr></thead>
        <tbody>
          <tr v-for="h in history" :key="h.id">
            <td>{{ h.table_name }}</td><td>{{ h.field }}</td>
            <td class="muted">{{ h.old_value }} → {{ h.new_value }}</td><td>{{ h.actor }}</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</section>`;
