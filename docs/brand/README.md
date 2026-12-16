# NodalRoute

![NodalRoute 标志、Dock 图标和单色版](preview.png)

左下和右上的圆点代表两个网络节点，连接两端的折带写出首字母 N。两个端点都使用陶橙色 `#EB643E`，呼应 Between Clay & Cosmos 中的「陶」。界面的状态指示器单独表示连接状态。

## 使用方式

![浅色和深色图标设计预览](appearances.png)

- 工具栏和网站图标使用[透明 SVG](../../apps/desktop/public/nodalroute.svg)，根据 `prefers-color-scheme` 调整折带的明暗。深色背景上将高光提亮至 `#FF8058`，两个端点保持陶橙色。另提供[浅底透明 PNG](nodalroute.png)。
- 文档和发布页使用[浅底组合标志](nodalroute-lockup.svg)或[深底组合标志](nodalroute-lockup-dark.svg)。字形已经转为路径，无需安装字体。另提供[透明 PNG](nodalroute-lockup.png)。
- Dock 图标有[浅色](nodalroute-app.svg)和[深色](nodalroute-app-dark.svg)两套设计。深色版使用石墨蓝底和更亮的折带，保持与浅色版相同的轮廓和留白。
- 菜单栏使用[接管模板](nodalroute-tray.svg)和[未接管模板](nodalroute-tray-disconnected.svg)，保留[通用单色版](nodalroute-mono.svg)供其他场景使用。两套模板都按 44 × 44 像素导出透明 RGBA PNG，保持圆心在 (8.5, 34) 和 (35.5, 10)。Tauri 在编译时嵌入 [tray.png](../../apps/desktop/src-tauri/icons/route/tray.png) 和 [tray-disconnected.png](../../apps/desktop/src-tauri/icons/route/tray-disconnected.png)，macOS 根据背景着色。

菜单栏待机时两点空心，N 的斜线断开。本地代理端口就绪后，左下点变实心。系统代理或 TUN 接管流量后，斜线接通，两点从左下到右上依次闪亮一次，随后保持实心。开启 macOS「减弱动态效果」会跳过短闪。[图标状态](../../apps/desktop/src-tauri/src/tray/status.rs)跟随流量接管状态，链路质量可在菜单栏弹窗查看。

## macOS 打包与验证

在 macOS 26 及以上版本，打包应用使用 [Icon Composer 工程](../../apps/desktop/src-tauri/icons/route/Icon.icon/icon.json)。系统按用户选择的图标外观渲染底板和高光，实际效果会随系统设置变化。正式构建由发布脚本调用 Xcode 26 或更新版本的 `actool` 编译图标。检查应用的 `Contents/Info.plist` 中 `CFBundleIconName` 为 `Icon`，再用 `xcrun assetutil --info` 检查 `Contents/Resources/Assets.car` 中的浅色 `Route` 和深色 `RouteDark` 图层。

开发模式、旧版 macOS 和未生成原生图标资源的构建使用 [PNG 图标](../../apps/desktop/src-tauri/icons/route/)。应用在启动和主窗口外观变化时更新 Dock。旧系统在应用退出后使用静态的 `icon.icns`。

## 设计记录

概念草图由内置 imagegen 生成。定稿重新绘制了曲线和字形，调整了间距、配色和小尺寸细节。以下为草图提示词。

> Use case: logo-brand. Design one distinctive, production-ready, minimal vector-like symbol for NodalRoute, a precise native Mac network routing app. Center a bold, compact uppercase N made of a single very thick smoothly bent ribbon with two 180-degree hairpin bends like a beautifully engineered transit route. The diagonal crosses from top left to bottom right, flowing over the vertical stems with a restrained depth gradient where it folds. The left vertical stem stops short and an isolated, perfectly round blue node sits just below it. In rotational symmetry, the right stem stops short with an isolated bright cyan node above it, matching the stroke thickness. Maintain enough white space around the terminal dots. Optical balance and elegantly curved transitions. Strong silhouette, unmistakable N at 18px, deeply saturated cobalt blue and luminous aqua, precise Swiss modernist geometry with the warmth of a friendly macOS utility. Flat white background, centered, generous padding. Symbol only, no text, no labels, no tile, no border, no shadow, no gloss, no glass, no mockup or presentation board.
