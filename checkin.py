#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WorkBuddy 每日自动签到 + 派猫猫旅行并领回礼物。
支持本地运行与 GitHub Actions 云端定时运行。纯标准库，零第三方依赖。

设计要点：
  1. 一次运行做两件事：签到领积分、猫猫旅行领礼物/派出；
  2. 幂等：先查状态，已签不重领、在途中不重派；
  3. 失败隔离：猫猫模块任何异常都不影响签到结论；
  4. token 只从 config.json / 环境变量 / 本地 auth 读取，不落日志。
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

API_BASE = os.environ.get("WORKBUDDY_ENDPOINT", "https://www.codebuddy.cn").rstrip("/")
CHECKIN_STATUS_URL = f"{API_BASE}/v2/billing/meter/checkin-activity-status"
DAILY_CHECKIN_URL = f"{API_BASE}/v2/billing/meter/daily-checkin"
TRAVEL_BASE = f"{API_BASE}/v2/activity/growth/buddy/travel"
REQUEST_TIMEOUT = 20
MAX_RETRY = 3
CODE_NO_NETWORK = -1

_WIN_AUTH_FILE = (
    Path(os.environ.get("LOCALAPPDATA", ""))
    / "CodeBuddyExtension"
    / "Data/Public/auth/workbuddy-desktop.info"
)
_MAC_AUTH_FILE = (
    Path.home()
    / "Library/Application Support/CodeBuddyExtension"
    / "Data/Public/auth/workbuddy-desktop.info"
)
_CLOUD_CONFIG_FILE = Path(__file__).resolve().parent / "config.json"


def log(msg: str) -> None:
    line = f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    try:
        print(line, flush=True)
    except UnicodeEncodeError:
        print(line.encode("utf-8", errors="replace").decode("utf-8", errors="replace"), flush=True)


def masked(value):
    """日志脱敏：长字符串只保留首尾。"""
    if isinstance(value, dict):
        return {k: masked(v) for k, v in value.items()}
    if isinstance(value, list):
        return [masked(v) for v in value]
    if isinstance(value, str) and len(value) > 24:
        return value[:6] + "***" + value[-4:]
    return value


def dig(obj, *keys):
    """逐层取值，任一层缺失返回 None。"""
    for k in keys:
        if isinstance(obj, dict) and k in obj:
            obj = obj[k]
        else:
            return None
    return obj


def unwrap(payload):
    """服务端统一 {code,msg,data} 信封，业务字段在 data 里。"""
    if isinstance(payload, dict) and isinstance(payload.get("data"), dict):
        return payload["data"]
    return payload if isinstance(payload, dict) else {}


# ---------------------------------------------------------------- 凭证

def _read_local_auth(auth_file: Path) -> dict | None:
    if not auth_file.exists():
        return None
    try:
        return json.loads(auth_file.read_text(encoding="utf-8"))
    except Exception as e:
        log(f"[!] 读取 auth 文件失败 ({auth_file}): {e}")
        return None


def _creds_from_env() -> dict | None:
    token = os.environ.get("WORKBUDDY_ACCESS_TOKEN", "").strip()
    if not token:
        return None
    return {
        "access_token": token,
        "account_name": os.environ.get("WORKBUDDY_ACCOUNT_NAME", "环境变量账号"),
        "uid": os.environ.get("WORKBUDDY_UID", "").strip() or None,
        "domain": os.environ.get("WORKBUDDY_DOMAIN", "www.codebuddy.cn").strip(),
        "enterprise_id": os.environ.get("WORKBUDDY_ENTERPRISE_ID", "").strip() or None,
    }


def _creds_from_config() -> dict | None:
    if not _CLOUD_CONFIG_FILE.exists():
        return None
    try:
        data = json.loads(_CLOUD_CONFIG_FILE.read_text(encoding="utf-8"))
        token = (data.get("access_token") or "").strip()
        if not token:
            return None
        return {
            "access_token": token,
            "account_name": data.get("account_name") or "云端账号",
            "uid": (data.get("uid") or "").strip() or None,
            "domain": (data.get("domain") or "www.codebuddy.cn").strip(),
            "enterprise_id": (data.get("enterprise_id") or "").strip() or None,
        }
    except Exception as e:
        log(f"[!] 读取 config.json 失败: {e}")
        return None


def load_credentials() -> dict | None:
    # CI 优先读 Secrets 注入的环境变量
    if os.environ.get("GITHUB_ACTIONS") or os.environ.get("CI"):
        creds = _creds_from_env()
        if creds:
            log(f"   使用环境变量 (账号: {creds['account_name']})")
            return creds

    creds = _creds_from_config()
    if creds:
        log(f"   使用 config.json (账号: {creds['account_name']})")
        return creds

    creds = _creds_from_env()
    if creds:
        log(f"   使用环境变量 (账号: {creds['account_name']})")
        return creds

    for auth_file, label in ((_WIN_AUTH_FILE, "Windows"), (_MAC_AUTH_FILE, "macOS")):
        data = _read_local_auth(auth_file)
        if not data:
            continue
        raw = data.get("auth", {}).get("accessToken")
        if isinstance(raw, dict):
            log(f"[!] {label} auth 中 accessToken 是加密信封，请运行 refresh_token.py 导出明文")
            continue
        token = (raw or "").strip() if isinstance(raw, str) else ""
        if not token:
            log(f"[x] {label} auth 中未找到 accessToken")
            continue
        account = data.get("account") or {}
        creds = {
            "access_token": token,
            "account_name": account.get("nickname") or f"{label}账号",
            "uid": (account.get("uid") or "").strip() or None,
            "domain": (data.get("auth", {}).get("domain") or "www.codebuddy.cn").strip(),
            "enterprise_id": (
                (account.get("enterpriseId") or account.get("enterprise_id") or "").strip() or None
            ),
        }
        log(f"   使用 {label} 本地 auth (账号: {creds['account_name']})")
        return creds

    log("[x] 未找到任何 token 来源，请配置 config.json 或环境变量")
    return None


def _build_headers(creds: dict) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {creds['access_token']}",
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": "WorkBuddy-Checkin/2.0",
    }
    if creds.get("uid"):
        headers["X-User-Id"] = creds["uid"]
    if creds.get("domain"):
        headers["X-Domain"] = creds["domain"]
    eid = creds.get("enterprise_id")
    if eid:
        headers["X-Enterprise-Id"] = eid
        headers["X-Tenant-Id"] = eid
    return headers


def request(url, headers, method="GET", payload=None, retry=True):
    """带有限重试的请求；写操作靠服务端幂等。"""
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    attempt = 0
    while True:
        attempt += 1
        try:
            with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
                raw = resp.read().decode("utf-8", "replace")
                try:
                    return resp.status, json.loads(raw) if raw else {}
                except ValueError:
                    return resp.status, {"raw": raw[:300]}
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try:
                parsed = json.loads(raw) if raw else {}
            except ValueError:
                parsed = {"raw": raw[:300]}
            if 300 <= e.code < 400 and attempt < MAX_RETRY:
                log(f"   · 收到 {e.code} 跳转，退避重试（{attempt}/{MAX_RETRY}）")
                time.sleep(2.0 * attempt)
                continue
            return e.code, parsed
        except Exception as e:
            if not retry or attempt >= MAX_RETRY:
                return CODE_NO_NETWORK, {"error": f"{type(e).__name__}: {e}"}
            log(f"   · 请求异常，退避重试（{attempt}/{MAX_RETRY}）")
            time.sleep(2.0)


def api_ok(code, body):
    return 200 <= code < 300 and (not isinstance(body, dict) or body.get("code", 0) == 0)


# ---------------------------------------------------------------- 签到

def _already_checked_in(code, body):
    if isinstance(body, dict):
        msg = str(body.get("msg") or "")
        if body.get("code") == 10001 or "已签" in msg:
            return True
    return False


def _fmt_already(status, via="今日已签过"):
    parts = []
    for label, key in (("今日 +%s", "today_credit"), ("连续 %s 天", "streak_days"),
                       ("累计 %s 积分", "total_credits")):
        if dig(status, key) is not None:
            parts.append(label % dig(status, key))
    return f"{via}（{'，'.join(parts)}）" if parts else via


def run_checkin(headers):
    """查状态 → 未签才领。返回 (ok, 汇报 dict)。"""
    scode, sbody = request(CHECKIN_STATUS_URL, headers, method="POST", payload={})
    log(f"  [签到-状态] HTTP {scode} {json.dumps(masked(sbody), ensure_ascii=False)}")
    if scode == CODE_NO_NETWORK:
        return False, {"result": "NETWORK", "report": "网络不可达，签到未完成"}
    if scode in (401, 403):
        return False, {"result": "AUTH", "report": f"认证被拒（HTTP {scode}），请重新运行 refresh_token.py"}
    if not (200 <= scode < 300):
        return False, {"result": "ERROR", "report": f"状态接口异常（HTTP {scode}）"}

    status = unwrap(sbody)
    if dig(status, "active") is False:
        name = dig(status, "activity_name")
        return True, {"result": "INACTIVE", "report": "签到活动未开启" + (f"（{name}）" if name else "")}
    if dig(status, "today_checked_in") in (True, 1):
        return True, {"result": "ALREADY", "report": _fmt_already(status)}

    ccode, cbody = request(DAILY_CHECKIN_URL, headers, method="POST", payload={})
    log(f"  [签到-领取] HTTP {ccode} {json.dumps(masked(cbody), ensure_ascii=False)}")
    if ccode == CODE_NO_NETWORK:
        return False, {"result": "NETWORK", "report": "领取请求未送达，签到未完成"}
    if ccode in (401, 403):
        return False, {"result": "AUTH", "report": f"认证被拒（HTTP {ccode}）"}
    if _already_checked_in(ccode, cbody):
        _, fresh = request(CHECKIN_STATUS_URL, headers, method="POST", payload={})
        return True, {"result": "ALREADY", "report": _fmt_already(unwrap(fresh), via="今日已签过（服务端判定）")}

    d = unwrap(cbody)
    credit = dig(d, "credit") or dig(d, "today_credit") or dig(d, "points")
    if credit is not None:
        _, fresh = request(CHECKIN_STATUS_URL, headers, method="POST", payload={})
        s = unwrap(fresh)
        bonus = "，且为连签奖励日" if dig(s, "is_streak_day") else ""
        streak, cum = dig(s, "streak_days"), dig(s, "total_credits")
        tail = f"（连续 {streak} 天{'，累计 ' + str(cum) + ' 积分' if cum is not None else ''}）" if streak is not None else ""
        return True, {"result": "CLAIMED", "credit": credit,
                      "report": f"成功领取 {credit} 积分{bonus}{tail}"}

    if isinstance(cbody, dict) and ("code" in cbody or "msg" in cbody):
        return False, {"result": "ERROR", "report": f"领取失败：{cbody.get('msg') or cbody.get('code')}（HTTP {ccode}）"}
    return False, {"result": "UNKNOWN", "report": "未识别的领取返回"}


# ---------------------------------------------------------------- 猫猫旅行

def _fmt_eta(arrive_at, server_now):
    """秒级时间戳差 → 人类可读；数据缺失不编造。"""
    if arrive_at is None or server_now is None:
        return ""
    try:
        left = int(arrive_at) - int(server_now)
    except (TypeError, ValueError):
        return ""
    if left <= 0:
        return "，已到家待领"
    if left < 3600:
        return f"，约 {max(1, left // 60)} 分钟后到家"
    return f"，约 {left / 3600:.1f} 小时后到家"


def run_buddy(headers, do_depart: bool = True):
    """先领已到家的旅行积分，再判断是否派出新一趟。"""
    notes: list[str] = []
    try:
        scode, sbody = request(TRAVEL_BASE + "/status", headers, method="GET")
        log(f"  [猫猫-状态] HTTP {scode} {json.dumps(masked(sbody), ensure_ascii=False)}")
        if scode == CODE_NO_NETWORK:
            return {"result": "NETWORK", "report": "网络不可达，猫猫未处理"}
        if scode in (401, 403):
            return {"result": "AUTH", "report": f"猫猫认证被拒（HTTP {scode}）"}
        if not (200 <= scode < 300):
            return {"result": "ERROR", "report": f"旅行状态接口异常（HTTP {scode}）"}

        body = unwrap(sbody)
        travel = dig(body, "state")
        daily_limit = bool(dig(body, "daily_limit_reached"))

        # 1) 已到家 → 先领礼物
        if travel == "arrived":
            ccode, cbody = request(TRAVEL_BASE + "/claim", headers, method="POST",
                                   payload={"record_id": dig(body, "record_id")})
            log(f"  [猫猫-领礼物] HTTP {ccode} {json.dumps(masked(cbody), ensure_ascii=False)}")
            got = dig(unwrap(cbody), "reward_credit")
            if api_ok(ccode, cbody) and got is not None:
                notes.append(f"领旅行礼物 +{got} 积分")
                travel = "idle"
            else:
                return {"result": "ERROR", "report": f"领礼物失败：{dig(cbody, 'msg') or '未知'}（HTTP {ccode}）"}

        elif travel == "traveling":
            loc = dig(body, "location", "name") or "?"
            notes.append(f"旅行中（{loc}{_fmt_eta(dig(body, 'arrive_at'), dig(body, 'server_now'))}）")

        # 2) 在途中 → 不派出
        if travel == "traveling":
            return {"result": "IN_TRIP", "report": "；".join(notes) or "猫猫在旅行中，无需派出"}

        # 3) 空闲 → 视名额派出
        if travel == "idle":
            if daily_limit:
                return {"result": "LIMIT_REACHED", "report": "；".join(notes + ["今日旅行名额已用完，不再派出"])}
            if not do_depart:
                return {"result": "IDLE", "report": "；".join(notes + ["猫猫空闲（本次不派出）"])}

            kcode, kbody = request(TRAVEL_BASE + "/config", headers, method="GET")
            log(f"  [猫猫-目的地] HTTP {kcode} {json.dumps(masked(kbody), ensure_ascii=False)}")
            locs = dig(unwrap(kbody), "locations")
            if not locs or not isinstance(locs[0], dict):
                return {"result": "ERROR", "report": "未取到可派目的地"}
            loc = locs[0]
            dcode, dbody = request(TRAVEL_BASE + "/depart", headers, method="POST",
                                   payload={"location_id": loc.get("id")})
            log(f"  [猫猫-派出] HTTP {dcode} {json.dumps(masked(dbody), ensure_ascii=False)}")
            if 200 <= dcode < 300:
                depart = unwrap(dbody)
                name = dig(depart, "location", "name") or loc.get("name") or "?"
                dur = dig(depart, "duration_hours") or dig(depart, "location", "duration_hours")
                notes.append(f"已派猫猫去{name}{f'（约 {dur} 小时后回）' if dur else ''}")
                return {"result": "DEPARTED", "report": "；".join(notes)}
            msg = dig(unwrap(dbody), "msg") or dig(dbody, "msg") or ""
            if "limit" in str(msg).lower() or dcode == 429:
                return {"result": "LIMIT_REACHED", "report": "；".join(notes + ["今日旅行名额已用完，不再派出"])}
            return {"result": "ERROR", "report": f"派出失败：{msg or '未知'}（HTTP {dcode}）"}

        # 兜底：未知状态不做写操作，避免误派误领
        return {"result": "UNKNOWN_STATE", "report": f"未识别的旅行状态：{travel}"}
    except Exception as e:
        return {"result": "ERROR", "report": f"猫猫模块异常（{type(e).__name__}: {e}）"}


# ---------------------------------------------------------------- 主流程

def main() -> int:
    log("=" * 56)
    log(f"  WorkBuddy 每日签到 + 猫猫旅行 --- {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    log("=" * 56)

    log("步骤 1/3: 获取凭证...")
    creds = load_credentials()
    if not creds:
        return 1
    headers = _build_headers(creds)

    log("步骤 2/3: 签到领积分...")
    checkin_ok, checkin = run_checkin(headers)
    log(f"  → {checkin['report']}")

    log("步骤 3/3: 猫猫旅行...")
    do_depart = os.environ.get("WORKBUDDY_NO_DEPART", "").strip() not in ("1", "true", "yes")
    try:
        buddy = run_buddy(headers, do_depart=do_depart)
    except Exception as e:
        buddy = {"result": "ERROR", "report": f"猫猫模块异常（{type(e).__name__}: {e}）"}
    log(f"  → {buddy.get('report', '')}")

    log("-" * 56)
    log(f"结论：签到{'成功' if checkin_ok else '失败'} ｜ 猫猫：{buddy.get('result')}")
    log(f"      签到：{checkin['report']}")
    log(f"      猫猫：{buddy.get('report', '')}")
    log("-" * 56)

    # 整体成败只看签到：猫猫失败不污染签到结论
    return 0 if checkin_ok else 1


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    sys.exit(main())
