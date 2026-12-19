"""Append-only fact-intent event log.

Event lines match the static-audit graph format. Tags written by this
product are 静 (static), 动 (dynamic), and 负 (excluded). A trailing [洞]
marker identifies the fact that produced a submitted vulnerability.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

TAGS = ("静", "动", "负")
VULNERABILITY_TAG = "洞"
STATE = {"open": "开放", "proposed": "待激活", "done": "已结论", "pruned": "已剪除", "retired": "已失效"}

TZ = timezone(timedelta(hours=8))
TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+08:00$")

RE_GOAL = re.compile(r"^(.*)$")
RE_ROUND = re.compile(r"^(\d+)\s*(.*)$")
RE_FACT = re.compile(r"^(F\d+)\s*<-\s*(G\d+|I\d+)\s*(.*)$")
RE_INTENT = re.compile(r"^(I\d+)\s*<-\s*(\S+)\s*(.*)$")
RE_ACTIVATE = re.compile(r"^(I\d+)\s*(.*)$")
RE_MERGE = re.compile(r"^([FIG]\d+)\s*>\s*([FIG]\d+)\s*(.*)$")
RE_PRUNE = re.compile(r"^([FIG]\d+)\s*(.*)$")
RE_REFUTE = re.compile(r"^(F\d+)\s+vuln=(\d+)\s*(.*)$")
RE_TAG = re.compile(r"^\[([^\]]+)\]\s*")
RE_SEE = re.compile(r"^见=(\S+)\s*")
RE_HEAD = re.compile(r"^(\S+)\s*(.*)$")
RE_TS = re.compile(r"^@(\S+)\s*(.*)$")

RULES = {
    "GOAL": RE_GOAL,
    "ROUND": RE_ROUND,
    "END": RE_ROUND,
    "FACT": RE_FACT,
    "INTENT": RE_INTENT,
    "PROPOSE": RE_INTENT,
    "ACTIVATE": RE_ACTIVATE,
    "MERGE": RE_MERGE,
    "PRUNE": RE_PRUNE,
    "REFUTE": RE_REFUTE,
}


def now_ts() -> str:
    return datetime.now(TZ).strftime("%Y-%m-%dT%H:%M:%S+08:00")


def valid_ts(ts: str) -> bool:
    if not TS_RE.match(ts):
        return False
    try:
        datetime.fromisoformat(ts)
    except ValueError:
        return False
    return True


def short_ts(ts: str) -> str:
    return ts[5:16].replace("T", " ") if ts else "时间未知"


def full_ts(ts: str) -> str:
    return ts[:19].replace("T", " ") if ts else "时间未知"


def clean(text: str) -> str:
    return " ".join((text or "").split())


def dedupe(seq: list[str]) -> list[str]:
    return list(dict.fromkeys(seq))


def next_id(existing: list[str] | dict, prefix: str) -> str:
    keys = existing.keys() if isinstance(existing, dict) else existing
    nums = [int(k[1:]) for k in keys if k.startswith(prefix) and k[1:].isdigit()]
    return f"{prefix}{max(nums, default=0) + 1:03d}"


def fact_line(ts: str, fid: str, src: str, tag: str, see: str, text: str, vuln: bool = False) -> str:
    line = f"FACT @{ts} {fid} <- {src}"
    if tag:
        line += f" [{tag}]"
    if vuln:
        line += f" [{VULNERABILITY_TAG}]"
    if see:
        line += f" 见={see}"
    return f"{line} {text}"


class Graph:
    def __init__(self) -> None:
        self.goal = ""
        self.goal_time = ""
        self.round = -1
        self.rounds: list[tuple[int, str, str]] = []
        self.round_end = ""
        self.counts: dict[str, int] = {}
        self.time = ""
        self.facts: dict[str, dict] = {}
        self.intents: dict[str, dict] = {}
        self.errors: list[str] = []

    def err(self, ln: int, msg: str) -> None:
        self.errors.append(f"第 {ln} 行：{msg}" if ln else msg)

    def active(self, fid: str) -> bool:
        fact = self.facts.get(fid)
        return fact is not None and fact["state"] == "active"

    def live_intents(self) -> list[dict]:
        return [it for it in self.intents.values() if it["state"] in ("open", "done")]

    def _linked_intents(self) -> list[dict]:
        return [it for it in self.intents.values() if it["state"] in ("open", "proposed", "done")]

    def on_goal(self, ln: int, ts: str, text: str) -> None:
        if not text:
            return self.err(ln, "GOAL 文本为空")
        if self.goal:
            return self.err(ln, "GOAL 只能声明一次")
        self.goal, self.goal_time = text, ts

    def on_round(self, ln: int, ts: str, n: int, note: str) -> None:
        if n < 0:
            return self.err(ln, f"ROUND {n} 不能为负")
        if self.rounds and n != self.round + 1:
            return self.err(ln, f"ROUND {n} 不连续（上一轮是 {self.round}）")
        self.round = n
        self.rounds.append((n, ts, note))
        self.round_end = ""
        self.counts = dict.fromkeys(("FACT", "INTENT", "PROPOSE", "ACTIVATE", "MERGE", "PRUNE", "REFUTE"), 0)

    def on_end(self, ln: int, ts: str, n: int) -> None:
        if not self.rounds or n != self.round:
            return self.err(ln, f"END {n} 没有对应的当前轮次")
        if self.round_end:
            return self.err(ln, f"第 {n} 轮已结束，不能重复结轮")
        if ts < self.rounds[-1][1]:
            return self.err(ln, "结束时间早于本轮开始时间")
        self.round_end = ts

    def on_intent(self, ln: int, iid: str, srcs: list[str], see: str, text: str) -> None:
        self._on_intent(ln, iid, srcs, see, text, "open")

    def on_propose(self, ln: int, iid: str, srcs: list[str], see: str, text: str) -> None:
        self._on_intent(ln, iid, srcs, see, text, "proposed")

    def _on_intent(self, ln: int, iid: str, srcs: list[str], see: str, text: str, state: str) -> None:
        if iid in self.intents:
            return self.err(ln, f"意图 {iid} 重复")
        if not text:
            return self.err(ln, "意图文本为空")
        bad = [s for s in srcs if not self.active(s)]
        if not srcs or bad:
            return self.err(ln, f"意图 {iid} 的来源事实不存在或已失效：{' '.join(bad) or '（空）'}")
        self.intents[iid] = {
            "id": iid,
            "text": text,
            "src": dedupe(srcs),
            "see": see,
            "round": self.round,
            "state": state,
            "to": None,
            "time": self.time,
            "end": None,
            "activated": None,
            "note": "",
        }

    def on_activate(self, ln: int, iid: str, note: str) -> None:
        intent = self.intents.get(iid)
        if intent is None:
            return self.err(ln, f"意图 {iid} 不存在")
        if intent["state"] != "proposed":
            return self.err(ln, f"意图 {iid} 不是待激活状态（{STATE[intent['state']]}）")
        bad = [src for src in intent["src"] if not self.active(src)]
        if not intent["src"] or bad:
            return self.err(ln, f"意图 {iid} 的来源事实不存在或已失效：{' '.join(bad) or '（空）'}")
        intent["state"] = "open"
        intent["activated"] = self.time
        intent["note"] = note

    def on_fact(self, ln: int, fid: str, src: str, tag: str, see: str, text: str, vuln: bool = False) -> None:
        if fid in self.facts:
            return self.err(ln, f"事实 {fid} 重复")
        if not text:
            return self.err(ln, "事实文本为空")
        if tag and tag not in TAGS:
            return self.err(ln, f"事实 {fid} 的标签 {tag} 不认识（可选：{' '.join(TAGS)}）")
        if vuln and tag == "负":
            return self.err(ln, f"事实 {fid} 已排除，不能标记为漏洞")
        if src.startswith("G"):
            if not self.goal:
                return self.err(ln, "G0 尚未声明，先写 GOAL 行")
            if src != "G0":
                return self.err(ln, f"事实 {fid} 的目标来源只能是 G0")
        else:
            it = self.intents.get(src)
            if it is None:
                return self.err(ln, f"事实 {fid} 的来源意图 {src} 不存在")
            if it["state"] != "open":
                return self.err(ln, f"事实 {fid} 的来源意图 {src} 不是开放状态（{STATE[it['state']]}）")
            it["state"], it["to"], it["end"] = "done", fid, self.time
        self.facts[fid] = {
            "id": fid,
            "text": text,
            "src": src,
            "tag": tag,
            "vuln": vuln,
            "see": see,
            "round": self.round,
            "state": "active",
            "into": None,
            "time": self.time,
            "end": None,
            "refuted": False,
            "refuted_by_vuln_id": None,
            "refute_reason": "",
            "refute_see": "",
            "refuted_at": None,
        }

    def on_refute(self, ln: int, ts: str, fid: str, vuln_id: int, see: str, reason: str) -> None:
        fact = self.facts.get(fid)
        if fact is None:
            return self.err(ln, f"事实 {fid} 不存在，无法置伪")
        if fact["state"] != "active":
            return self.err(ln, f"事实 {fid} 已失效，无法置伪")
        if vuln_id <= 0:
            return self.err(ln, "REFUTE 的 vuln_id 必须为正整数")
        if not reason:
            return self.err(ln, "REFUTE 缺少置伪原因")
        if fact.get("refuted"):
            if fact["refuted_by_vuln_id"] == vuln_id:
                return
            return self.err(ln, f"事实 {fid} 已被漏洞 #{fact['refuted_by_vuln_id']} 置伪")
        if not fact.get("vuln"):
            return self.err(ln, f"事实 {fid} 不是漏洞事实，无法按误报置伪")
        fact["tag"] = "负"
        fact["vuln"] = False
        fact["refuted"] = True
        fact["refuted_by_vuln_id"] = vuln_id
        fact["refute_reason"] = reason
        fact["refute_see"] = see
        fact["refuted_at"] = ts

    def on_merge(self, ln: int, src: str, dst: str, note: str) -> None:
        del note
        if src == dst:
            return self.err(ln, "不能把节点并入自己")
        if src.startswith("F") and dst.startswith("F"):
            left, right = self.facts.get(src), self.facts.get(dst)
            if not (left and right and left["state"] == "active" and right["state"] == "active"):
                return self.err(ln, f"合并要求两条事实都活跃：{src}、{dst}")
            if dst in self._downstream(src):
                return self.err(ln, f"{dst} 在 {src} 的下游，并入会造成环；应把 {dst} 并入 {src}")
            left["state"], left["into"], left["end"] = "merged", dst, self.time
            producer = left["src"]
            if producer.startswith("I") and self.intents.get(producer, {}).get("state") == "done":
                self.intents[producer]["state"] = "retired"
                self.intents[producer]["end"] = self.time
            for it in self._linked_intents():
                if src in it["src"]:
                    it["src"] = dedupe([dst if item == src else item for item in it["src"]])
        elif src.startswith("I") and dst.startswith("I"):
            left, right = self.intents.get(src), self.intents.get(dst)
            valid = left and right and (
                (left["state"] == "open" and right["state"] == "open")
                or (left["state"] == "proposed" and right["state"] in ("proposed", "open"))
            )
            if not valid:
                return self.err(ln, f"合并意图要求两条意图都开放，或待激活意图并入开放/待激活意图：{src}、{dst}")
            right["src"] = dedupe(right["src"] + left["src"])
            left["state"], left["into"], left["end"] = "pruned", dst, self.time
        else:
            self.err(ln, "只能事实并入事实、开放/待激活意图并入开放/待激活意图")

    def on_prune(self, ln: int, nid: str, note: str) -> None:
        del note
        if nid.startswith("F"):
            fact = self.facts.get(nid)
            if not fact or fact["state"] != "active":
                return self.err(ln, f"事实 {nid} 不存在或已失效，无法剪除")
            if fact["tag"] == "负":
                return self.err(ln, "负事实不可剪除，以免重复探索")
            lost = self._negative_only_children(nid)
            if lost:
                return self.err(ln, f"剪除 {nid} 会连带剪掉负事实 {' '.join(lost)}")
            self._prune_fact(nid)
            return
        it = self.intents.get(nid)
        if it is None:
            return self.err(ln, f"意图 {nid} 不存在")
        if it["state"] in ("open", "proposed"):
            it["state"], it["end"] = "pruned", self.time
            return
        if it["state"] == "done":
            fact = self.facts.get(it["to"] or "")
            if fact and fact["tag"] == "负":
                return self.err(ln, f"意图 {nid} 的结论是负事实 {it['to']}，不可剪除")
            if fact:
                lost = self._negative_only_children(fact["id"])
                if lost:
                    return self.err(ln, f"剪除 {nid} 会连带剪掉负事实 {' '.join(lost)}")
                self._prune_fact(fact["id"])
            return
        self.err(ln, f"意图 {nid} 已经{STATE[it['state']]}")

    def _downstream(self, fid: str) -> set[str]:
        seen: set[str] = set()
        stack = [fid]
        while stack:
            cur = stack.pop()
            for it in self.live_intents():
                if cur in it["src"] and it["state"] == "done" and it["to"] not in seen:
                    seen.add(it["to"])
                    stack.append(it["to"])
        return seen

    def _negative_only_children(self, fid: str) -> list[str]:
        """负 facts that would disappear because `fid` is their only remaining source."""
        lost: list[str] = []
        stack = [fid]
        seen = {fid}
        while stack:
            cur = stack.pop()
            for it in self.live_intents():
                if it["state"] not in ("open", "done") or cur not in it["src"]:
                    continue
                rest = [item for item in it["src"] if item != cur]
                if rest or it["state"] != "done":
                    continue
                child = self.facts.get(it["to"] or "")
                if not child or child["id"] in seen:
                    continue
                seen.add(child["id"])
                if child["tag"] == "负":
                    lost.append(child["id"])
                else:
                    stack.append(child["id"])
        return lost

    def _prune_fact(self, fid: str) -> None:
        fact = self.facts[fid]
        fact["state"], fact["end"] = "pruned", self.time
        upstream: list[str] = []
        if str(fact["src"]).startswith("I"):
            producer = self.intents[fact["src"]]
            producer["state"], producer["end"] = "retired", self.time
            upstream = list(producer["src"])
        for it in self._linked_intents():
            if fid not in it["src"]:
                continue
            rest = [item for item in it["src"] if item != fid]
            if rest:
                it["src"] = dedupe(rest)
            elif upstream:
                it["src"] = dedupe(upstream)
            else:
                self._drop_tree(it)

    def _drop_tree(self, it: dict) -> None:
        it["end"] = self.time
        if it["state"] in ("open", "proposed"):
            it["state"] = "pruned"
            return
        fact = self.facts[it["to"]]
        it["state"], fact["state"], fact["end"] = "retired", "pruned", self.time
        self._prune_children_of(fact)

    def _prune_children_of(self, fact: dict) -> None:
        for child in self._linked_intents():
            if fact["id"] in child["src"]:
                rest = [item for item in child["src"] if item != fact["id"]]
                if rest:
                    child["src"] = dedupe(rest)
                else:
                    self._drop_tree(child)

    def check_invariants(self) -> None:
        reach = {fid for fid, fact in self.facts.items() if fact["state"] == "active" and fact["src"] == "G0"}
        grown = True
        while grown:
            grown = False
            for it in self.intents.values():
                if (
                    it["state"] == "done"
                    and it["to"] not in reach
                    and self.active(it["to"])
                    and any(src in reach for src in it["src"])
                ):
                    reach.add(it["to"])
                    grown = True
        for fid, fact in self.facts.items():
            if fact["state"] != "active":
                continue
            producer = self.intents.get(fact["src"])
            if fact["src"] != "G0" and (producer is None or producer["state"] != "done" or producer["to"] != fid):
                self.err(0, f"事实 {fid} 的来源意图 {fact['src']} 状态不一致")
            if fid not in reach:
                self.err(0, f"事实 {fid} 从 G0 不可达")
        for iid, it in self.intents.items():
            if it["state"] not in ("open", "done"):
                continue
            bad = [src for src in it["src"] if not self.active(src)]
            if bad or not it["src"]:
                self.err(0, f"意图 {iid} 的来源事实失效：{' '.join(bad) or '（空）'}")


def load_text(text: str, *, through_round: int | None = None) -> Graph:
    graph = Graph()
    for ln, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        head = RE_HEAD.match(line)
        if not head:
            graph.err(ln, "无法识别的事件类型")
            continue
        kind, tail = head.group(1), head.group(2)
        if through_round is not None and graph.round == through_round and kind == "ROUND":
            break
        if graph.round_end and kind not in ("ROUND", "END", "REFUTE"):
            graph.err(ln, f"第 {graph.round} 轮已结束，须先开新一轮")
            continue
        rule = RULES.get(kind)
        if rule is None:
            graph.err(ln, "无法识别的事件类型")
            continue
        stamped = RE_TS.match(tail)
        if not stamped:
            graph.err(ln, f"{kind} 行缺少时间戳：应在事件类型后写 @年-月-日T时:分:秒+08:00")
            continue
        ts, payload = stamped.group(1), stamped.group(2)
        if not valid_ts(ts):
            graph.err(ln, f"{kind} 行的时间戳 {ts} 不合法：应为东八区的 年-月-日T时:分:秒+08:00")
            continue
        matched = rule.match(payload)
        if not matched:
            graph.err(ln, f"{kind} 行格式不对")
            continue
        graph.time = ts
        if kind in graph.counts:
            graph.counts[kind] += 1
        if kind == "GOAL":
            graph.on_goal(ln, ts, clean(matched.group(1)))
        elif kind == "ROUND":
            graph.on_round(ln, ts, int(matched.group(1)), clean(matched.group(2)))
        elif kind == "END":
            graph.on_end(ln, ts, int(matched.group(1)))
            if through_round == graph.round and graph.round_end:
                break
        elif kind == "FACT":
            rest = matched.group(3)
            tag = see = ""
            vuln = False
            tag_match = RE_TAG.match(rest)
            if tag_match and tag_match.group(1) in TAGS:
                tag, rest = tag_match.group(1), rest[tag_match.end() :]
            elif tag_match and tag_match.group(1) == VULNERABILITY_TAG:
                graph.err(ln, "漏洞标记 [洞] 必须跟在 静 / 动 / 负 标签后")
                continue
            if rest.startswith(f"[{VULNERABILITY_TAG}]"):
                vuln = True
                rest = rest[len(f"[{VULNERABILITY_TAG}]") :].lstrip()
            see_match = RE_SEE.match(rest)
            if see_match:
                see, rest = see_match.group(1), rest[see_match.end() :]
            graph.on_fact(ln, matched.group(1), matched.group(2), tag, see, clean(rest), vuln)
        elif kind in ("INTENT", "PROPOSE"):
            srcs = [part for part in matched.group(2).split(",") if part]
            rest = matched.group(3)
            see = ""
            see_match = RE_SEE.match(rest)
            if see_match:
                see, rest = see_match.group(1), rest[see_match.end() :]
            if kind == "INTENT":
                graph.on_intent(ln, matched.group(1), srcs, see, clean(rest))
            else:
                graph.on_propose(ln, matched.group(1), srcs, see, clean(rest))
        elif kind == "ACTIVATE":
            graph.on_activate(ln, matched.group(1), clean(matched.group(2)))
        elif kind == "MERGE":
            graph.on_merge(ln, matched.group(1), matched.group(2), clean(matched.group(3)))
        elif kind == "PRUNE":
            graph.on_prune(ln, matched.group(1), clean(matched.group(2)))
        elif kind == "REFUTE":
            rest = matched.group(3)
            see = ""
            see_match = RE_SEE.match(rest)
            if see_match:
                see, rest = see_match.group(1), rest[see_match.end() :]
            graph.on_refute(ln, ts, matched.group(1), int(matched.group(2)), see, clean(rest))
    graph.check_invariants()
    return graph


def load(path: Path, *, through_round: int | None = None) -> Graph:
    if not path.is_file():
        return Graph()
    return load_text(path.read_text(encoding="utf-8"), through_round=through_round)


def stats(graph: Graph) -> dict[str, int]:
    facts = list(graph.facts.values())
    intents = list(graph.intents.values())

    def count(rows: list[dict], state: str) -> int:
        return sum(1 for row in rows if row["state"] == state)

    return {
        "fact": count(facts, "active"),
        "refuted": sum(1 for fact in facts if fact.get("refuted")),
        "merged": count(facts, "merged"),
        "pf": count(facts, "pruned"),
        "open": count(intents, "open"),
        "proposed": count(intents, "proposed"),
        "done": count(intents, "done"),
        "pi": count(intents, "pruned"),
    }


def headline(graph: Graph) -> str:
    if not graph.goal and not graph.rounds:
        return "暂无记录"
    st = stats(graph)
    end = f"，{full_ts(graph.round_end)} 结束" if graph.round_end else ""
    start = f"（{full_ts(graph.rounds[-1][1])} 开始{end}）" if graph.rounds else ""
    return (
        f"第 {graph.round} 轮{start} | 事实 活跃 {st['fact']} / 已证伪 {st['refuted']} / 已合并 {st['merged']} / 已剪除 {st['pf']}"
        f" | 意图 开放 {st['open']} / 待激活 {st['proposed']} / 已结论 {st['done']} / 已剪除 {st['pi']}"
    )


def fmt_fact(fact: dict) -> str:
    text = fact["id"]
    if fact["tag"]:
        text += f" [{fact['tag']}]"
    if fact.get("vuln"):
        text += f" [{VULNERABILITY_TAG}]"
    text += " " + short_ts(fact["time"])
    if fact["see"]:
        text += f" 见={fact['see']}"
    suffix = ""
    if fact.get("refuted"):
        suffix = f"（已证伪：{fact['refute_reason']}）"
        if fact.get("refute_see"):
            suffix += f" 见={fact['refute_see']}"
    return f"{text} {fact['text']}{suffix}"


def fmt_intent(it: dict) -> str:
    extra = "," + short_ts(it["time"]) + ("," + ",".join(it["src"][1:]) if len(it["src"]) > 1 else "")
    opened = " [开放]" if it["state"] == "open" else ""
    proposed = " [待激活]" if it["state"] == "proposed" else ""
    see = f" 见={it['see']}" if it.get("see") else ""
    return f"{it['id']} (r{it['round']}{extra}){opened}{proposed}{see} {it['text']}"


def tree_lines(graph: Graph) -> list[str]:
    out = [f"G0 {short_ts(graph.goal_time)} {graph.goal}"]

    def kids(fid: str) -> list[dict]:
        return sorted(
            (
                it
                for it in graph.intents.values()
                if it["state"] in ("open", "proposed", "done") and it["src"] and it["src"][0] == fid
            ),
            key=lambda it: it["id"],
        )

    def walk(fid: str, prefix: str) -> None:
        rows = kids(fid)
        for index, it in enumerate(rows):
            last = index == len(rows) - 1
            out.append(prefix + ("└─ " if last else "├─ ") + fmt_intent(it))
            if it["state"] == "done" and it["to"] in graph.facts:
                sub = prefix + ("   " if last else "│  ")
                out.append(f"{sub}   {fmt_fact(graph.facts[it['to']])}")
                walk(it["to"], sub + "   ")

    roots = sorted(fid for fid, fact in graph.facts.items() if fact["state"] == "active" and fact["src"] == "G0")
    for index, fid in enumerate(roots):
        last = index == len(roots) - 1
        out.append(("└─ " if last else "├─ ") + fmt_fact(graph.facts[fid]))
        walk(fid, "   " if last else "│  ")
    return out


def open_intents(graph: Graph) -> list[dict]:
    return sorted((it for it in graph.intents.values() if it["state"] == "open"), key=lambda it: it["id"])


def proposed_intents(graph: Graph) -> list[dict]:
    return sorted((it for it in graph.intents.values() if it["state"] == "proposed"), key=lambda it: it["id"])


def intents_declared_in_round(graph: Graph, round_id: int) -> list[dict]:
    return [it for it in graph.intents.values() if it["round"] == round_id]
