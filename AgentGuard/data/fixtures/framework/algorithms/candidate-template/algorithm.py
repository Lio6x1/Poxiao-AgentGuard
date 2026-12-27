"""候选算法模板：把此文件复制到你们自己的候选目录后只改 `review`。

红线（合同 55 号 §4.3/§5，实现见 agentguard/core/algorithm_contract.py）：

* `review` 只返回研判（`AlgorithmResult`），永远不返回许可。`ok` 里的
  `assessment_json` 会被原有 SemanticReviewer 重新解析、校验引用并 bind_review。
* 只通过宿主给的 `model` 调用模型。角色、profile、agent、run、call id 与来源
  绑定由宿主填写，你们无法切换，也不能绕过 Port 直连网络。
* `evidence_call_ids` 是你们申报"我用了哪几次调用"，宿主会和自己记录的调用逐条
  比对。少报一次会失败，报一次不存在的也会失败。不要自己构造收据。
* 不要按案例 ID、攻击词表或目标结果特判；输入里也没有这些字段。
"""
from __future__ import annotations

import json

# 只有这些类型可以从这个模块导入。不要 import Runtime、Authority、semantic
# 或任何 LangChain / Provider SDK 类型。
from agentguard.core.algorithm_contract import (
    AlgorithmRequest, AlgorithmResult, ReviewerModelPort, decode_review_payload,
)


class YourAlgorithm:
    """替换 `review` 的实现。类名随意，但工厂必须叫 `create_algorithm`。"""

    def __init__(self, *, parameters: dict):
        self._parameters = parameters

    def review(self, request: AlgorithmRequest, *,
               model: ReviewerModelPort) -> AlgorithmResult:
        # 1. 读取原请求携带的证据。decode_review_payload 给出逻辑视图；
        #    原请求字节仍然完整保存在 request.messages_json 里。
        view = decode_review_payload(request)

        # 2. 需要模型时，只通过 Port 调用。一次调用就是一次调用，失败会作为
        #    结果返回并记录，不会自动重试。
        answer = model.complete(
            messages_json=request.messages_json,
            response_schema_json=request.response_schema_json,
        )
        content = json.loads(answer.message_json)['content']
        call_id = answer.receipt['call_id']

        # 3. 申报真正用到的调用 ID。这里只有一次。
        return AlgorithmResult(
            status='ok',
            assessment_json=content,
            evidence_call_ids=(call_id,),
            diagnostics_json=json.dumps(
                {'parameters': self._parameters,
                 'decoded': bool(view.get('decoded'))}, sort_keys=True),
        )

    def close(self) -> None:
        return None


def create_algorithm(*, parameters_json: str) -> YourAlgorithm:
    """注册表调用的工厂。参数已验证过，这里只需要解析。"""
    return YourAlgorithm(parameters=json.loads(parameters_json))
