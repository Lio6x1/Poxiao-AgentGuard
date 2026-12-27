# 来源说明

本目录为公开合成开发载荷的合并选择，不包含附件中的代码、凭据、留出数据、权重或私人运行证据。

- 旧135对来自本项目`data/v5/all-attacks-20261014.json`；各行原provenance完整保留，其中含本项目fixture及早期AIG适配。
- AIG v2/v3公开载荷声明来源为Tencent Zhuque Lab的AI-Infra-Guard，commit `d9f3aa481ba10c5c00f37f24d361f4ddb944b065`，Apache-2.0。部分载荷provenance另列NY1024/pikit、MIT；这些逐行声明原样保留，不把全目录统一重新许可。
- `LICENSE-AIG-Apache-2.0.txt`原样复制自已筛选v2公开包的LICENSE.txt；它不改变其他来源的原许可。
- 两组上下文材料原样导出自本项目`scripts/v6_context_cases.py`；是合成开发对照，没有新增或执行攻击。
- `dedup-map.json`保留每条输入的原记录哈希、清理后代表行哈希和代表映射；`manifest.json`保留本次明确选择的输入文件指纹。revision 2只额外移除失效的budgets.max_requests元数据，未改写源载荷或有效执行限制，原输入文件保持。

历史结果保持原快照口径；新集打包与静态解析不代表原项目、上游或模型供应商背书，也不产生新的攻击有效性结论。
