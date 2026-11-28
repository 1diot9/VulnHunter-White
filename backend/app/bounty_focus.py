"""Optional bounty mining focus; it never changes submission gates."""

import json

BOUNTY_TYPES = {
    "rce": "命令注入 / 代码执行", "ssti": "服务端模板注入", "deserialization": "反序列化 / JNDI",
    "sqli": "SQL 注入", "xml": "XML 注入 / XXE", "file_ops": "任意文件读写删除等操作",
    "upload": "危险文件上传", "traversal": "文件包含 / 目录遍历", "ssrf": "内网 SSRF",
    "disclosure": "敏感信息泄露", "auth": "认证绕过", "idor": "越权", "dos": "拒绝服务",
    "stored_xss": "存储型 XSS", "csrf": "高危 1-click CSRF", "secret": "服务端硬编码密钥",
    "other": "其他有实际危害的漏洞",
}


def parse_bounty_focus(value):
    if value is None:
        return None
    if not isinstance(value, list) or not value or any(not isinstance(x, str) or x not in BOUNTY_TYPES for x in value):
        raise ValueError("请选择至少一种有效的赏金漏洞类型")
    return list(dict.fromkeys(value))


def load_bounty_focus(value):
    if not value:
        return None
    try:
        return parse_bounty_focus(json.loads(value))
    except (ValueError, TypeError):
        return None


def bounty_focus_prompt(value):
    selected = load_bounty_focus(value)
    if selected is None:
        return ""
    return ("## 用户选择的赏金挖掘重点\n"
            "本轮围绕以下类型开展挖掘：" + "、".join(BOUNTY_TYPES[x] for x in selected) + "。\n"
            "不要主动扩展到未选类型；这是挖掘方向，不是提交或审核的额外限制，偶然发现其他符合既有规则的漏洞仍可提交。")
