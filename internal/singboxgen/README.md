# internal/singboxgen — sing-box 配置生成

把 `internal/configimport` 的中立模型节点（`[]configimport.Node`）生成
sing-box JSON 配置。这是全项目唯一与 sing-box 内核耦合的地方。

- **锁定基线：sing-box 1.12+ schema**（2026-12-17 按官方配置文档
  https://sing-box.sagernet.org/en/docs/configuration/ 核对字段名；
  当时最新稳定版 1.14.9）。DNS 用 1.12+ typed 写法、route 用
  action 写法、anytls 需 1.12+。升级内核版本须回归本包测试。
- 出站：shadowsocks / vmess / vless（含 Reality）/ trojan /
  hysteria2 / tuic / anytls + selector（手动）+ urltest（自动）+
  direct + block。传输 ws / grpc / http(h2) / httpupgrade / quic。
- 入站：本地 mixed `127.0.0.1:18080`（避开家链 17890、Clash 7890、
  sing-box 客户端常用 2080）；局域网共享 `0.0.0.0:18081` 默认关，
  开启时只放行私有网段来源。
- 模式：rule（私有网段 + geosite-cn/geoip-cn 直连，其余代理）/
  global（除私有网段外全代理）/ direct（全直连）。
- DNS：国内域名走直连 DNS（默认 `https://223.5.5.5/dns-query`），
  其余走远程 DNS（默认 `https://1.1.1.1/dns-query`，经代理）；
  FakeIP 可选（默认关）。以上基础设施默认值明示、可配、可关，
  不是代理出口（design.md §6）。
- 规则集远程 .srs 默认直连下载（取舍见包注释「规则集离线首启」），
  可换 URL、可关、可设缓存文件路径。
- 不支持的节点（XHTTP、SSR、未知协议、缺关键参数等）明示跳过并
  按原因分类计数，中文原因；全部跳过返回错误，不生成空配置。
- 同一输入字节级确定性输出。

Clash 导入的嵌套字段（ws-opts / grpc-opts / h2-opts / http-opts /
httpupgrade-opts / reality-opts / plugin-opts、alpn 列表）已由导入层
展开进 Node.Params（headers 为 JSON 对象串、plugin-opts 转 SIP003
plugin_opts），本包据此生成传输/TLS/插件参数；参数真缺失时仍降级
生成并给中文警告或明示跳过，不假装支持。TUN 入站、Clash API、
WireGuard endpoint 不在本包范围。
