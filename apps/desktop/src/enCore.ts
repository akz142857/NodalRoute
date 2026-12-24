// English for maintenance text composed by the core. {0} marks inserted values,
// which stay verbatim. Results may join several sentences, so match in sequence.
export const coreEnglish: Record<string, string> = {
  // Reasons a hardening plan is refused
  "远端系统不是 Debian，拒绝执行自动加固。": "The server does not run Debian. Automatic hardening was refused.",
  "未检测到可用的 systemd 环境。": "No usable systemd environment was found.",
  "sing-box.service 当前状态异常（load={0}, active={1}），请先恢复服务。": "sing-box.service is not healthy (load={0}, active={1}). Restore the service first.",
  "未找到 /etc/sing-box/config.json，已拒绝执行。": "/etc/sing-box/config.json was not found. Nothing was run.",
  "配置目录 /etc/sing-box 包含额外的 JSON 文件（{0}），非单配置部署，已拒绝执行。": "/etc/sing-box contains extra JSON files ({0}), so this is not a single-file deployment. Nothing was run.",
  "仅支持 -c /etc/sing-box/config.json 或仅含唯一 config.json 的 -C /etc/sing-box（可选 -D /var/lib/sing-box）部署，检测到其他配置方式，已拒绝执行。": "Only -c /etc/sing-box/config.json, or -C /etc/sing-box holding a single config.json (optionally with -D /var/lib/sing-box), is supported. Another setup was found and nothing was run.",
  "缺少远端配置与 unit 状态摘要，无法确保变更前一致性，已拒绝执行。": "The digest of the remote configuration and unit is missing, so the state before the change cannot be verified. Nothing was run.",
  "检测到其他 sing-box systemd 实例（{0}），为避免影响其他实例已拒绝执行。": "Other sing-box systemd instances were found ({0}). Nothing was run, to avoid affecting them.",
  "当前 SSH 账号无 root 或免密 sudo 权限，无法安装 systemd 安全 drop-in。": "This SSH account has neither root nor passwordless sudo, so the systemd security drop-in cannot be installed.",
  "现有 drop-in（{0}）内容包含非纯加固项或存在冲突（{1}），已拒绝执行。": "The existing drop-in ({0}) contains settings beyond hardening or conflicts with it ({1}). Nothing was run.",
  "无法按内容核验现有 drop-in（{0}），拒绝按文件名放行，已中止加固。": "The content of the existing drop-in ({0}) could not be verified. Hardening was stopped.",
  "未在 /etc/sing-box/config.json 中匹配到对应的 Shadowsocks 入站。": "No matching Shadowsocks inbound was found in /etc/sing-box/config.json.",
  "未在 /etc/sing-box/config.json 中匹配到对应的 Hysteria2 入站。": "No matching Hysteria2 inbound was found in /etc/sing-box/config.json.",
  "Hysteria2 入站未启用 TLS，存在配置疑义，已拒绝执行。": "TLS is not enabled on the Hysteria2 inbound, which looks like a configuration problem. Nothing was run.",
  "仅支持 Shadowsocks 2022 或 Hysteria2 协议的自建节点一键加固。": "Hardening supports only self-hosted Shadowsocks 2022 or Hysteria2 nodes.",
  "证书或私钥路径位于用户目录（{0}），应用 ProtectHome=yes 存在断服风险，已拒绝自动加固。": "A certificate or key is in a home directory ({0}). ProtectHome=yes could stop the service, so hardening was refused.",
  "证书或私钥路径（{0}）不在受信任配置目录内，为避免影响服务已拒绝自动加固。": "A certificate or key ({0}) is outside the trusted configuration directories. Hardening was refused to avoid affecting the service.",
  "当前 sing-box.service 已满足目标最小加固基线，无需重复变更。": "sing-box.service already meets the hardening baseline. No change is needed.",
  "本地内核未在当前配置上运行：执行加固前请先启动当前配置，以便变更后对实际选定节点进行转发复测。": "The local core is not running this profile. Start it before hardening, so forwarding through the selected node can be retested after the change.",
  // Plan preview
  "注意：重启 sing-box.service 会短暂中断同一台服务器上的全部入站节点（共 {0} 个：{1}）。": "Note: restarting sing-box.service briefly interrupts every inbound on this server ({0} in total: {1}).",
  "注意：重启 sing-box.service 会短暂中断当前服务器上的代理连接。": "Note: restarting sing-box.service briefly interrupts proxy connections on this server.",
  "加互斥锁并复核配置与 unit 摘要，备份现有 90-nodalroute-hardening.conf 状态，并在确认服务端独立定时回滚（{0} 秒）就绪后再执行修改。": "Takes a lock, rechecks the configuration and unit digest, backs up the current 90-nodalroute-hardening.conf, and changes anything only after the server's own rollback timer ({0} s) is ready.",
  "仅写入 sing-box.service 专属增量安全 drop-in（绝不覆盖现有 drop-in、不扩大原有权限、不修改 config.json 权限）。": "Writes only an additional security drop-in for sing-box.service. Existing drop-ins, granted permissions and config.json permissions are not changed.",
  "已有 90-nodalroute-hardening.conf": "90-nodalroute-hardening.conf present",
  "未安装 90-nodalroute-hardening.conf": "90-nodalroute-hardening.conf not installed",
  "使用实际启动参数执行 `{0}`、systemctl daemon-reload、重启 sing-box.service（将短暂影响同机全部节点），随后执行 SSH 隔离复核与维护目标节点的实际转发复测。": "Runs `{0}` with the actual start arguments, then systemctl daemon-reload, and restarts sing-box.service (briefly affecting every node on this server). Then rechecks isolation over SSH and retests forwarding through the maintained node.",
  "两项复测全部通过后在窗口内解除服务端定时回滚": "Cancels the server's rollback timer within the window once both retests pass",
  "不会修改 /etc/sing-box/config.json 内容或文件权限": "Does not change the content or permissions of /etc/sing-box/config.json",
  "不会覆盖或修改任何既有 drop-in（如 20-*.conf）或主单元文件": "Does not overwrite or change existing drop-ins (such as 20-*.conf) or the main unit file",
  "不会扩大 CapabilityBoundingSet 或写路径权限": "Does not widen CapabilityBoundingSet or writable paths",
  "不会修改服务器防火墙规则（ufw / nftables / iptables / 云安全组）": "Does not change firewall rules (ufw / nftables / iptables / cloud security groups)",
  "不会修改 SSH 配置、端口或 authorized_keys": "Does not change the SSH configuration, port or authorized_keys",
  "不会修改或读取任何代理密码、用户列表或 TLS 私钥": "Does not change or read proxy passwords, user lists or TLS private keys",
  "不会修改其他系统服务或其他 sing-box 实例，也不会执行自动升级": "Does not change other services or other sing-box instances, and does not upgrade anything",
  // Certificate pins
  "应用可信证书指纹需要显式确认。": "Applying a trusted certificate fingerprint requires explicit confirmation.",
  "证书核验凭证已过期或不存在，请重新核验指纹。": "The certificate verification has expired or does not exist. Verify the fingerprint again.",
  "仅 Hysteria2 节点支持可信证书指纹绑定。": "Only Hysteria2 nodes support trusted certificate fingerprints.",
  "节点端点在核验后已发生变化，已中止应用，请重新核验。": "The node endpoint changed after verification. Nothing was applied. Verify again.",
  "自建节点绑定已变更，请重新核验。": "The self-hosted binding changed. Verify again.",
  "SSH 绑定信息已变更，请重新核验。": "The SSH binding changed. Verify again.",
  "指纹已保存，但自动重载运行内核失败（{0}）；重启内核后将生效。": "The fingerprint was saved, but reloading the running core failed ({0}). It takes effect after the core restarts.",
  "指纹已撤销，但自动重载运行内核失败（{0}）；重启内核后将生效。": "The fingerprint was revoked, but reloading the running core failed ({0}). The running core still enforces it until it restarts.",
  "指纹已保存；当前由 TUN 接管流量，请重新开启 TUN 使更改生效。": "The fingerprint was saved. TUN is carrying traffic now; turn TUN off and on again to apply it.",
  "指纹已撤销；当前由 TUN 接管流量，请重新开启 TUN 使更改生效。": "The fingerprint was revoked. TUN still enforces it; turn TUN off and on again to apply the change.",
  // Before a change
  "请先执行一次只读安全体检，再预览一键加固方案。": "Run a read-only security check before previewing hardening.",
  "上次体检结果已过期（超过 5 分钟），请重新执行只读体检后再预览加固。": "The last check is older than 5 minutes. Run it again before previewing hardening.",
  "节点端点或 SSH 绑定在上次体检后已变化，请重新执行只读体检。": "The node endpoint or SSH binding changed since the last check. Run the check again.",
  "无法确认远端 sing-box 启动配置模式，已拒绝加固。": "How the remote sing-box loads its configuration could not be confirmed. Hardening was refused.",
  "缺少远端配置与 unit 状态摘要，请重新体检。": "The digest of the remote configuration and unit is missing. Run the check again.",
  "一键加固必须经过明确预览与显式确认后方可执行。": "Hardening requires a preview and explicit confirmation.",
  "加固预览已过期或无效，请重新体检并生成预览。": "The hardening preview has expired or is invalid. Run the check and preview again.",
  "自建节点绑定或端点已发生变化，已取消执行加固。": "The self-hosted binding or endpoint changed. Hardening was canceled.",
  "缺少关联的新鲜体检记录，请重新执行只读体检。": "No recent check belongs to this plan. Run the read-only check again.",
  "体检记录已过期或已更新，请重新生成加固预览。": "The check has expired or was replaced. Preview hardening again.",
  "本地内核未按当前配置运行该节点，无法执行转发复测，已拒绝执行加固。请重新加载配置后重试。": "The local core is not running this node from the current profile, so forwarding cannot be retested. Hardening was refused. Reload the profile and retry.",
  "体检或预览已过期，未修改服务器。请重新体检。": "The check or preview has expired. The server was not changed. Run the check again.",
  // Results
  "已核实本次备份回滚，原配置、服务和节点转发均已恢复。": "Rollback verified. The previous configuration, the service and node forwarding are restored.",
  "尚未核实本次备份回滚和原线路状态，请重新体检。": "The rollback and the original route are not yet verified. Run the check again.",
  "未能确认加固结果。若服务端已启动保护计时器，将在 {0} 秒内独立自动回滚。": "The result of hardening could not be confirmed. If the server had started its timer, it rolls back by itself within {0} s.",
  "远端应用失败且立即回滚未能确认恢复。服务端定时器到期后会再试一次，请稍后重新体检；仍未恢复时执行手动恢复。": "Applying failed and the immediate rollback could not be confirmed. The server tries again when its timer expires. Run the check later, and restore manually if it has still not recovered.",
  "远端配置校验或服务重启失败，服务端已自动回滚至变更前状态。": "The configuration check or service restart failed. The server rolled back to its previous state.",
  "远端配置或 systemd 单元在体检后已变化，已中止加固且未作任何修改。": "The remote configuration or systemd unit changed after the check. Hardening stopped and nothing was changed.",
  "远端存在进行中的加固或待触发的回滚任务，已拒绝并发执行。": "Another hardening run or a pending rollback exists on the server. This run was refused.",
  "服务端独立回滚定时器未能就绪，已在修改前安全中止。": "The server's rollback timer did not become ready. Stopped before changing anything.",
  "服务器上已有时间更晚的备份，通常是本机时间偏慢。请校准时间后重试，未作任何修改。": "The server already has a backup with a later time, usually because this computer's clock is slow. Correct the time and retry. Nothing was changed.",
  "远端前置条件校验未通过，未对服务进行修改。": "A precondition on the server was not met. The service was not changed.",
  "SSH 复核未确认 sing-box.service 处于启用并生效全部新增安全指令。": "The SSH recheck did not confirm that sing-box.service is active with every new security directive in effect.",
  "最小范围加固已应用，SSH 与维护目标节点的实际转发复测均已通过，服务端定时回滚已解除。": "Hardening applied. The SSH recheck and the forwarding retest through the maintained node both passed, and the server's rollback timer is canceled.",
  "加固已通过复测并提交，但提交后的回读未确认。请重新体检。": "Hardening passed its retests and was committed, but reading it back did not confirm the result. Run the check again.",
  "提交确认已超过回滚窗口，服务端定时器已自动回滚至变更前状态。": "The confirmation missed the rollback window. The server rolled back to its previous state.",
  "复测通过，但未能确认解除服务端定时回滚。{0} 秒窗口到期后请重新体检，核对加固是否保留。": "The retests passed, but canceling the server's rollback timer could not be confirmed. Run the check after the {0} s window to see whether hardening was kept.",
  "变更后复测未通过，已通过 SSH 立即回滚至备份状态并恢复 sing-box.service。": "The retest after the change failed. The backup was restored over SSH and sing-box.service is back.",
  "变更后复测失败且无法经 SSH 立即回滚，服务器独立定时回滚将在 {0} 秒内自动恢复原配置。": "The retest after the change failed and SSH could not roll back at once. The server's own timer restores the previous configuration within {0} s.",
  "请重新体检以核实服务器备份。": "Run the check again to verify the server backup.",
  "服务器或备份状态已变化，请重新体检并确认最新备份。": "The server or its backups changed. Run the check again and confirm the latest backup.",
  "无法解析远端手动恢复结果。": "The result of the manual restore could not be read.",
  "该备份不是当前生效的加固，未执行恢复。请重新体检后重试。": "This backup does not belong to the hardening now in effect. Nothing was restored. Run the check again and retry.",
  "加固文件在应用后被其他程序或人员修改，已保留现有内容，未执行恢复。请在服务器上核对。": "The hardening file was edited after it was applied. Its content was kept and nothing was restored. Check it on the server.",
  "该备份已恢复过，请勿重复回滚。": "This backup was already restored.",
  "远端手动恢复未确认成功，请在服务器本机检查 /var/backups/nodalroute-sing-box。": "The manual restore was not confirmed. Check /var/backups/nodalroute-sing-box on the server.",
  "已按备份恢复 sing-box.service 配置并确认服务运行正常。": "The sing-box.service configuration was restored from the backup and the service is running.",
  "已执行恢复脚本，但未能确认本次备份已恢复且服务正常，请重新体检核对。": "The restore ran, but the restored backup and a healthy service could not be confirmed. Run the check again.",
  // Protected route during maintenance
  "维护需要稳定的 TUN、全局模式和固定公网 IP 节点。请检查当前线路后重试。": "Maintenance needs stable TUN, global mode and a node with a fixed public IP. Check the current route and retry.",
  "原线路 HTTPS 复测失败，已返回备用节点。": "The HTTPS retest of the original route failed. Switched back to the backup node.",
  "已恢复原出口 {0} 和维护前的断线保护设置。": "The original exit {0} and the earlier kill switch setting are restored.",
  "原节点状态未确认，继续使用 {0}，请复查后再切回。": "The original node is not confirmed. Still using {0}; check before switching back.",
  "维护线路清理未完全确认，请检查当前节点及全机断线保护。{0}": "Cleanup of the maintenance route was not fully confirmed. Check the current node and the kill switch. {0}",
  "维护线路无法通过本机代理完成 HTTPS 验证。": "The maintenance route could not complete HTTPS verification through the local proxy.",
  "当前出口与维护目标共用服务器。请先选择其他服务器。": "The current exit is on the server being maintained. Choose another server first.",
  "当前保护策略不允许此操作。请先在概览解除保护。": "The current protection policy does not allow this. Turn protection off in Overview first.",
  "没有可用的异机固定 IP 备用节点，未修改服务器。": "No backup node with a fixed IP on another server is available. The server was not changed.",
  "防火墙启用后，备用节点不可达。": "The backup node is unreachable once the firewall is on.",
  "备用线路预检失败，未写服务器。请检查断线保护。{0} / {1}": "The backup route check failed. The server was not changed. Check the kill switch. {0} / {1}",
  "备用线路预检失败，未写服务器。{0}": "The backup route check failed. The server was not changed. {0}",
};

type Pattern = { match: RegExp; text: string };
let patterns: Pattern[] | null = null;

function build(): Pattern[] {
  const literal = (key: string) => key.replace(/\{\d+\}/g, "").length;
  return Object.entries(coreEnglish)
    .sort(([a], [b]) => literal(b) - literal(a))
    .map(([key, text]) => {
      const source = key
        .split(/\{\d+\}/)
        .map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
        .join("([^]+?)");
      // A trailing value has no delimiter, so it takes the rest of the message.
      return { match: new RegExp("^" + source + (key.endsWith("}") ? "$" : "")), text };
    });
}

/** Returns null unless the whole message is known, so nothing is half translated. */
export function translateCore(message: string): string | null {
  patterns ??= build();
  const out: string[] = [];
  let rest = message.trim();
  while (rest) {
    let hit: RegExpExecArray | null = null;
    let text = "";
    for (const pattern of patterns) {
      hit = pattern.match.exec(rest);
      if (hit) {
        text = pattern.text;
        break;
      }
    }
    if (!hit) return null;
    const values = hit.slice(1).map((value) => translateCore(value) ?? value);
    out.push(text.replace(/\{(\d+)\}/g, (_, i) => values[Number(i)]).trim());
    rest = rest.slice(hit[0].length).replace(/^\s*(\|\s*)?/, "");
  }
  return out.length ? out.join(" ") : null;
}
