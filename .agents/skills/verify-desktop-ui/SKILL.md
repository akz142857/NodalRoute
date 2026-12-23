---
name: verify-desktop-ui
description: 验收 NodalRoute 桌面界面、交互、无障碍或视觉回归，使用本地构建、合成数据和 Playwright 截图。
---

# 桌面验收

1. 按 [验证矩阵](../../../docs/VALIDATION.md) 构建当前分支，确认未设置 B5_DESKTOP_VARIANT。使用 scripts/desktop-smoke.py 的合成 IPC 和本地资源拦截。先复现用户路径，再补能失败的断言。
2. 对照 src/api.ts 的参数与响应类型。使用可访问名称或角色定位，等待事件或最终断言。对刷新、切页和隐藏恢复，控制回包顺序，检查旧结果和重复提交。
3. 对布局改动验证 880×600 和宽窗口、明暗主题、长文本、键盘焦点与溢出。按需用 WebKit 复测。保留 target 下的脱敏截图，实际查看改动区域，说明与参考图的差异。
4. 报告浏览器和运行范围。模拟成功不能证明原生 IPC 授权、WebView2、系统托盘、管理员对话框或真实网络有效。
