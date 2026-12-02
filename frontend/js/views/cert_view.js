export const certView = `
<section class="view" v-if="tab===5">
  <header class="view-head"><h2>审定证书</h2><p class="muted">正式证须已封存 DUS；只读角色禁写正式证册，闸在服务端令牌×在册角色双写核对</p></header>
  <details class="help-block">
    <summary>落库路径说明（seedtrial-12 已择甲路径）</summary>
    <p><b>甲路径（现行）</b>：调度令牌核验（令牌角色声明与 users 在册角色双写核对）与正式证插入放进同一事务；只读观察员令牌或角色角标错位 → 事务失败回滚，正式证表零增，审计另落「鉴权驳回」痕。</p>
    <p>草案可先落影子草案，齐套且持「只读写证互斥」锁后由服务端升正；未持锁方只记争用痕，正式证位禁写。</p>
    <p>列表红/绿一律以服务端裁决 <code>display_tone</code> 为准：只读主体写出的 formal 遗留行显示红色「鉴权驳回」，不得凭 cert_kind=formal 刷成调度成功绿。</p>
  </details>
  <div class="panel" v-if="!canDispatch">
    <p class="hint" style="margin-top:0">当前为只读角色：本页不提供发证按钮仅为界面约束，真正的鉴权闸在证书服务写口——任何观察员/角色错位令牌调用正式发证、草案或升正都会被服务端 403 拒绝且正式证表零增；驳回与争用可在「操作审计」页查看。</p>
  </div>
  <div class="panel" v-if="canDispatch">
    <div class="toolbar">
      <select v-model.number="certForm.season_id"><option v-for="s in seasons" :key="s.id" :value="s.id">{{ s.code }}</option></select>
      <select v-model.number="certForm.variety_id"><option v-for="v in varieties" :key="v.id" :value="v.id">{{ v.name }}</option></select>
      <input v-model="certForm.conclusion" placeholder="审定结论" style="min-width:180px" />
      <button class="btn" @click="draftCert">写草案</button>
      <button class="btn accent" @click="postFormalCert">正式发证</button>
      <button class="btn" @click="promoteCert">升正草案</button>
    </div>
    <p class="hint">未封存 DUS 时正式发证不得落正式行；正式发证/升正还须通过「只读写证互斥」锁闸，败阵只留争用痕。</p>
  </div>
  <table class="data-table stripe">
    <thead><tr><th>证号</th><th>季</th><th>品种</th><th>性质</th><th>鉴权裁决</th><th>结论</th><th>开立人</th></tr></thead>
    <tbody>
      <tr v-for="c in certificates" :key="c.id" :class="c.cert_kind">
        <td>{{ c.cert_no || '—' }}</td><td>{{ c.season_code }}</td><td>{{ c.variety_name }}</td>
        <td>
          <span class="pill" :class="c.display_tone || 'warn'">
            {{ c.kind_label || (c.cert_kind==='formal' ? '正式证' : (c.cert_kind==='draft' ? '影子草案' : '已作废')) }}
          </span>
        </td>
        <td>
          <span class="pill" :class="c.display_tone || 'warn'" :title="c.authz_state">
            {{ c.authz_label || '未裁决' }}
          </span>
        </td>
        <td>{{ c.conclusion }}</td>
        <td class="muted">{{ c.created_by }}<span v-if="c.issuer_role" class="muted">（{{ c.issuer_role }}）</span></td>
      </tr>
      <tr v-if="!certificates.length"><td colspan="7" class="muted">暂无证书记录</td></tr>
    </tbody>
  </table>
</section>`;
